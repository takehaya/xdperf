# Packet templates and encapsulation for TCP flows

> The standalone `--tcp` and `xdp_tx_tcp` / `xdp_rx_tcp` have been removed. Plugins such as `tcpflow.go` now use the mixed path, and a TCP setting of 0 means the default. The descriptions below of the standalone entry points and CLI settings record the design at the time it was written.

## Scope and stages

Let a plugin pass an Ethernet frame it generates to a `kind: "tcp_flow"` entry of `PacketVariantSet`.
The allocation, end conditions, port assignment and send records of [mixed variants](design_mixed_variants.md) stay as they are, and the state machine of the [TCP engine](design_xdp_tcp.md) is shared.
Stages 1 to 4 are implemented in #120, #125 and #126.
The per-stage plans and measurement records below are kept as the design and results at the time.
For the current way to specify these and their limits, see the [mixed transmission guide](mixed_variants.md) and the stage 4 implementation spec later in this page.
For example, stage 1 rejected variable_params; stage 4 relaxed this for the inner source IP only.

| Stage | Scope | Branch |
|---|---|---|
| 1 | Per-group base_packet, Ethernet, up to 2 VLAN tags, IPv4/IPv6, fixed TCP options | feat/tcp-flow-template |
| 2 | 256-byte template, generic TX patch table, VXLAN/GENEVE RX, VXLAN E2E | feat/tcp-flow-encap |
| 3 | RX for SRv6, GTP-U, GRE, IPIP and MPLS | feat/tcp-flow-rx-tunnels |
| 4 | Timestamps, payload pattern, per-flow variable_params | feat/tcp-flow-payload |

For the symmetric tunnels that the receiver's `--tcp-server --tcp-tunnel` supports, see section 12 of the [responder design](design_xdp_tcp.md).
A TCP-only set also uses the mixed entry point, under the same conditions: `pattern=mixed` and at most 16 variants.
Packet-only TX/RX uses the existing entry points.

## Field ownership

The engine updates the TCP seq, ack, flags, window, data offset and source port, the IP/UDP lengths, and the checksums.
The IPv4 ID follows the existing `--tcp-ip-id`.
In shared mode it uses a per-CPU counter; in per-flow mode it starts from the template's ID and increments per flow.
The TCP reserved bits and urgent pointer are kept from the template, but the flags, URG included, belong to the state machine.
ECN is not implemented, so the ECN field of every IP header is set to 0.
DSCP, TTL, the DSCP part of the IPv6 traffic class, and the flow label are kept.
Input length and checksum values are treated as placeholders.
To send broken headers, TCP that does not follow the state machine, or fragments, use a packet variant.

When base_packet is given, its MAC and IP addresses are used and route lookup does not overwrite them.
The host still checks the TX device, MTU and maximum frame length.
Combining `--tcp-src-ip`, `--tcp-dst-mac` or `--tcp-vlan-*` with a template is rejected, to avoid implicit overrides.
A group without base_packet uses the existing route resolution and header generation.

## Stage 1 plugin API

The following example shows only the TCP variant of a mixed set.
`base_packet.data` is the base64 string that JSON encoding makes of the SDK's `[]byte`; the example holds minimal Ethernet/IPv4/TCP headers.
The length must equal the actual number of bytes.

```json
{
  "kind": "tcp_flow",
  "weight": 1,
  "base_packet": {
    "data": "AgAAAAACAgAAAAABCABFAAAoAABAAD8GAADAAAIBwAACAicQFFEAAAAAAAAAAFAA//8AAAAA",
    "length": 54
  },
  "tcp_flow": {
    "destination": "192.0.2.2:5201",
    "syn_options": "BAIBAQ==",
    "data_options": "AQEBAQ==",
    "flows": [{"bytes": "65536"}, {"bytes": "262144"}]
  }
}
```

destination can be omitted when base_packet is given.
When both are given, the destination IP and destination port of the inner TCP must match it.
Groups may have different destinations.
Each group gets its own port range. With two-dimensional expansion, the source IPs within a group share the same port range.
base_packet ends at the fixed TCP header; TCP options go in dedicated fields.
The input TCP data offset is ignored; it is derived from the length of the generated options.
Stage 1 rejects IPv4 options, IPv6 extension headers, fragments, and payload after the TCP header.
`variable_params` and `checksums` are still rejected.

`syn_options` and `data_options` are base64 byte strings too.
The host puts the existing MSS(4) + NOP(1) + WS(3, value 7) at the start of the SYN options.
User SYN options are at most 32 bytes and data options at most 40 bytes, padded at the end with NOP to a 4-byte boundary (with zeros after EOL).
TLVs whose content does not change per segment, such as NOP, EOL, SACK-Permitted and experimental options, are kept.
Only zero padding is allowed after EOL.
Invalid TLV lengths, duplicates of the engine-owned MSS/WS, Timestamps, SACK blocks, MPTCP, TFO, TCP-AO and TCP-MD5 are rejected.
Timestamps are enabled only through the dedicated stage 4 setting.
Received SACK blocks are ignored, and the existing go-back-N retransmission continues.

The MSS is capped at the device MTU and frame limit minus the extra L2 tags, IP, TCP and data options.
It starts from the existing default MSS and subtracts the extra headers.
An explicit `--tcp-mss` is treated as the base value without options, and the extra options are subtracted from it.
The total length of the SYN is checked separately.
The data options are also subtracted from the peer's advertised MSS to update the flow's effective MSS.
The minimum effective MSS stays at the existing 64 bytes.

## BPF maps and transmission

The existing `tcp_cfg_map` holds the global flow_count, port_base, drain/abort and the settings of the existing mode.
`tcp_template_map` is an ARRAY of 16 entries that holds the per-group templates.
When the source IP varies, `tcp_src_ip_map` is looked up as well.
`tcp_flow.template_id` selects the group, and `src_ip_id` refers to the per-flow IP.
The state machine receives the per-group MSS and the existing control settings.
When the end control is rewritten, drain/abort is passed to the groups as well.

A stage 1 value contains the following.

- `tcp_cfg`: addresses, ports, pseudo_sum, MSS, L3/L4 offsets and the existing retransmission settings.
- `prefix`: the bytes before TCP. Up to 64 bytes in stage 1, 256 bytes in stage 2.
- `tcp_header[20]`: a fixed header that keeps the plugin-owned fixed bits.
- `syn_options[40]`, `data_options[40]` and their lengths.

Mixed TX restores the prefix with a dedicated builder and generates the TCP header and options.
To avoid sending data left by a mixed packet or earlier SYN options, the frame is first shrunk to the fixed TCP header and then extended with zeros.
The TCP checksum is computed from the precomputed address sum plus the sum of the generated header.
In stages 1/2 the payload is zero, so the payload is never scanned.
ACKs and RSTs sent by RX use the same builder.
This way RX shares with TX the QinQ restoration, the per-group DSCP/TTL, and re-encapsulation into the tunnel.
On RX, per-flow IPv4 IDs are assigned inside the flow lock.

## Stage 2 patch table

BPF does not depend on the tunnel type; it applies the prefix and a validated patch table.
Go parses the known structures and checks them against the offsets, kinds and constants that the plugin gave.
The host never fills in the patch table implicitly.
The engine always handles the inner IP length and checksum; the table covers the outer headers.
The following is an example for Ethernet/IPv4/UDP/VXLAN/Ethernet/IPv4/TCP.
Offsets count from the start of the frame, and segment_len is defined as the sum of the inner TCP header, options and payload.

```json
{
  "encapsulation": {
    "inner_l3_offset": 64,
    "inner_l4_offset": 84,
    "lengths": [
      {"offset": 16, "kind": "ipv4", "constant": 70},
      {"offset": 38, "kind": "udp", "constant": 50}
    ],
    "ipv4_checksums": [14],
    "udp_checksums": [{"offset": 34, "ip_offset": 14, "mode": "zero"}],
    "udp_source_port": {"offset": 34, "base": 49152, "count": 16384}
  }
}
```

`encapsulation` is a child of `tcp_flow`.
Each patch list is ordered in parse order from outer to inner; missing and duplicate entries are rejected.
The kind in lengths distinguishes ipv4 (total length), ipv6 (payload length), udp and gtpu; each value is a uint16 in network byte order.
At run time, constant + segment_len is checked for overflow.
`udp_source_port` is `base + ((inner TCP source port - tcp_port_base) % count)`. Retransmissions and RX replies get the same value, and so do flows in a two-dimensional group that share a port.
The check verifies that base, count and their sum fit in the port range, and that the given offset is the source port of a parsed outer UDP header.

For the outer UDP checksum, zero is allowed only over IPv4; over IPv6, lco is required.
LCO assumes that a correct inner TCP checksum has been written, and derives the sum over the whole inner TCP segment from the complement of the TCP pseudo-header sum.
It adds the UDP pseudo-header, the UDP header, and the headers from right after UDP up to the inner TCP; a zero result becomes 0xffff.
At an odd offset the byte phase is swapped.
With several UDP layers, the computation goes from the inside out, and each outer layer uses the inner checksum already finalized.
No scan proportional to the payload length is made.

The 256-byte template limit covers everything up to the fixed TCP header.
The maximum numbers of patches are 8 lengths, 4 IPv4 checksums and 4 outer UDP checksums, with up to 4 nested layers of parsing.
Go checks the lengths and structure of VXLAN, GENEVE, GTP-U, SRv6, GRE, IPIP and MPLS.
Unknown structures, IPv4 options, fragments and unsupported extensions are rejected with a reason.
The GENEVE variable option length, GTP-U optional fields, the GRE optional key and the MPLS bottom-of-stack are parsed and their bounds checked.
While the supported TX and RX structures differ, settings that rely on unsupported RX are explained clearly.

## Receive side and flow matching

Mixed RX gets its own TCP parser, so the executed instructions of the existing `--tcp` and packet-only RX do not grow.
It parses Ethernet and up to two VLAN tags, then strips known encapsulations one at a time, up to a limit.
The declared length of each layer is checked against both the end of its parent layer and the end of the frame.
It checks the IP version, IPv4 IHL, IPv6 next header, fragmentation, UDP length, the VXLAN I flag, and the GENEVE version, critical flag and option length.
Frames over a limit, with unsupported structures, or fragmented are passed to the host without updating flow state.
An invalid TCP length is dropped once the frame has been matched to a flow.

If every group is one-dimensional, the flow number is the inner TCP destination port minus `port_base`.
If there are two-dimensional groups, `tcp_port_group_map` first maps the destination port to a group.
The port offset within the group, `dport - port_first`, is added to `flow_first` for a one-dimensional group, or, for a two-dimensional group, to the first index that `tcp_rx_ip_map` returns for the group and the inner destination IP.
The `template_id` and `src_ip_id` of the selected flow are then used to check the inner addresses and the peer port too.
Outer IP, VNI, MAC and UDP ports are not part of the flow key.
A reply without encapsulation is accepted too if the inner tuple matches.
Even in a two-dimensional group, the pair of inner source IP and source port is unique, so the inner tuple of a reply identifies the flow.
This works even when the outer path is asymmetric, but using outer attributes as a security boundary is out of scope.

Stage 2 can strip VXLAN and GENEVE.
ARP and IPv6 ND (ICMPv6 types 133 to 137) inside a tunnel are passed (PASS) to the host's neighbor resolution and are not counted as outer UDP.
Other unmatched UDP goes to the existing --recv outer UDP counting, and RX replies for the target TCP flows are sent with the group's TX template.
Stage 3 adds SRv6 (SRH length and segments_left), GTP-U (G-PDU, limit on extension headers), GRE (version/flags), IPIP and MPLS (maximum number of labels and IPv4/IPv6 detection).
These parsers do not add outer addresses to the match conditions either.

## The verifier and older kernels

No access goes through a stack pointer plus a variable offset.
TCP/IP edits use fixed-size local arrays or bounds-checked packet pointers, and the prefix in the map is copied as small blocks at fixed offsets.
The 256-byte prefix is not copied whole onto the stack; an unrolled copy writes it from the map to the frame.
The partial block at the end uses constant-size writes.
Every variable offset has an upper bound, and both a range check before the addition and a data_end check are used.
bpf_spin_lock is never held while calling a helper.

In #121 even small loops increased the state count on older verifiers, so the copy, the fixed-length checksum and the short VLAN scan are unrolled explicitly.
Tunnel parsing has a fixed depth limit.
No new dependency on `bpf_loop` is added, and the minimum helper requirements stay the same.
A successful compile is not enough to pass: local BPF load, BPF_PROG_RUN, CI and the existing vimto kernel matrix are checked.
If the verifier rejects a program, its log is examined for variable stack accesses and state counts.

## Stage 4 design

### Stage 4 implementation plan (job C)

Stage 4 is implemented on `feat/tcp-flow-payload`, with `feat/tcp-flow-rx-tunnels` as the PR base.
The following three features are added to the same template generation path.
When they are unused, BPF constants set at startup remove their branches and helper functions from verification, and nothing is added to the regular TCP and packet-only entry points.

- For Timestamps, the plugin sets only `tcp_flow.timestamps`. The engine generates 12 bytes (NOP, NOP, kind=8, length=10, TSval, TSecr) at the start of the options of SYN and regular segments. If the SYN-ACK does not agree to it, it is not added afterward. TSval is the monotonic clock in milliseconds truncated to 32 bits, kept non-decreasing within the flow lock. TSecr and TS.Recent for PAWS are kept in the flow state. Following [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323.html), old timestamps and missing timestamps after agreement are excluded from state updates, and RSTs are not discarded based on whether they carry a timestamp. TS.Recent older than 24 days expires. The options total at most 40 bytes, and the engine's options are placed before EOL.
- The payload pattern, `tcp_flow.payload_pattern`, is a base64 string of up to 256 bytes. Unset and all-zero are normalized to the existing zero generation. Within the same flow lock as the send decision, `bytes_acked + uint32(seq - snd_una)` is computed, and the repeating pattern is selected from the 64-bit stream position. Retransmissions, short tails, positions beyond 4 GiB and seq wrap produce the same content. The pattern repetition is extended to an even period of up to 512 bytes, and partial sums of 16-bit words are prepared at startup. The checksum is computed from the period sum and the difference for the remainder, so only the writes at send time scale with payload length. The outer UDP LCO uses the existing inner TCP checksum.
- Per-flow variable_params require an explicit base_packet and evaluate sequential or mixed once at startup. As a safe allowed range, they start with byte subranges of the inner source IP. Engine-owned areas such as destination, header structure, lengths, ports, options and checksums are rejected. Source IPs and pseudo-header sums are shared through `tcp_src_ip_map`. Regular transmission, retransmission, close handling and RX matching all use the same source IP.

Allowing arbitrary variable_params offsets wholesale would make ownership of encapsulation identifiers, RX matching and the outer UDP pseudo-header sum unclear.
So the initial stage 4 API is limited to the inner source IP, and unsupported ranges are explicit errors.
Copying the payload partial sums for every flow would cost memory, so patterns are kept separately in a per-group map of up to 16 entries.

Testing combines Go input validation, BPF_PROG_RUN checks of the generated bytes against an independent checksum, and veth E2E against a Linux TCP peer.
It covers Timestamps agreed and not agreed, SYN retransmission, PAWS, timestamp wrap, identical payload on retransmission, and positive and negative RX matching with per-flow IPs.
The PR is created after the full sudo race tests, all examples, lint and OCR are done, and then Copilot and CI are checked.

Performance uses the same veth, CPU placement, MSS, window and batch as the existing mixbench, and compares existing mixed TCP and packet-only with the new features unused.
Over 6 blocks, the order of conditions and the base/head order are randomized, and each pair runs back to back.
For throughput and startup time, the mean paired difference and a two-sided 95% CI (t distribution) are reported; a wide CI is not taken as proof of equivalence.
The result table from this plan, the [summary CSV](../ja/benchmarks/tcp-flow-payload/summary.csv) and the [check script](../ja/benchmarks/tcp-flow-payload/verify.py) are kept in Git.
Raw logs, per-run CSVs and build outputs were not kept, so the results cannot be rechecked from the aggregates alone.

`tcp_flow.timestamps: true` enables engine-generated TSval/TSecr.
It is negotiated in the SYN and not sent to peers that do not support it.
TSval comes from a monotonic clock; for TSecr, the received timestamp is kept in the flow state.
Tests cover retransmission times, PAWS, 32-bit wrap and the values during SYN retransmission, and the option length is accounted for in the MSS and checksum.

`tcp_flow.payload_pattern` takes a base64 string of up to 256 bytes.
The 64-bit offset from the start of the stream selects pattern[index % length].
The retransmission position is recovered from bytes_acked and the seq difference, so the same content is generated beyond 4 GiB and across seq wrap.
A zero pattern uses the existing constant-time checksum; other patterns precompute partial sums over the period.

`variable_params` is evaluated per flow at startup and does not change per segment.
Overlap with engine-owned ranges and changes to header types or lengths are rejected.
When addresses change, the pseudo-header sum and RX matching data are kept per flow, and a separate memory limit is set for expanding all flows.
MPTCP, TFO and TCP-AO/MD5 are still not implemented at this stage and are rejected.

## Testing and performance

Unit tests cover invalid base lengths, EtherType, VLAN depth, IP version/fragment, destination mismatch, TLVs, forbidden options, MSS boundaries, and patch tables with missing, duplicated, overlapping or out-of-range entries.
BPF_PROG_RUN tests capture the SYN, data, short tail, FIN, retransmissions and RX ACKs, and Go checks their checksums and bytes independently.
They check that the MAC/IP/DSCP/TTL/options of two or more groups do not mix, and cover QinQ, the IPv6 flow label, RX length checks, replies without encapsulation, UDP LCO and entropy.
Reuse of mixed frames is tested with nonzero input data to detect payload contamination.

The veth E2E tests run with sudo, using XDPerf on the sending side and xdperf-sink in the receiving netns.
Stage 1 tests Ethernet, VLAN, QinQ, IPv4/IPv6 and multiple groups.
Stage 2 terminates kernel TCP inside a Linux vxlan device and checks accepted/closed, received bytes, and bytes_acked in the send ledger.
The existing examples and all Go tests are run too, after the BPF objects are regenerated.

The performance pass condition is that no extra lookup, copy or parsing is added to the TX and RX hot paths of the existing `--tcp` and packet-only modes.
The load-time memory of the new maps and the growth of the flow struct are reported separately.
Mixed TCP costs more by the group lookup, prefix copy, option handling and RX parsing.
Instruction counts and BPF_PROG_RUN duration are compared under the same conditions; PPS/Gbps on a physical NIC is recorded when a test setup is available.
Success on veth is not used to estimate throughput on a physical NIC.

## Open issues and implementation decisions

- Unknown fixed options are accepted after the TLV and forbidden-kind checks. The host cannot guarantee what unknown options mean.
- Nesting that cannot be expressed within 256 bytes and the patch table limits is rejected. Raising the limits will be decided after measuring the verifier and performance.
- Hardware VLAN stripping on RX is absorbed by the restored TX template. Since outer attributes are not checked, this does not authenticate VLANs.
- LCO requires the inner checksum to be valid. This invariant must also hold when stage 4 payload generation is added.
- IPv6 extension headers and the SRv6 TCP pseudo-header destination are kept apart. Inner TCP under an SRH is not confused with an SRH attached to TCP's own IPv6 header; the latter is rejected until it is explicitly supported.
- If no older-kernel VM is at hand, the PR states the CI results and what was not tested.

## Stage 1 measurements

BPF instruction counts generated with clang-22 were unchanged: packet TX 391, packet RX 176, regular TCP RX 1126.
Regular TCP TX went from 1086 to 1088 instructions because of a difference in compiler-generated code for the retransmission statistics, but it has no extra lookup or template handling.
Mixed TCP TX went from 1117 to 2058 instructions, and the new mixed TCP RX has 2221 instructions (instruction counts are not throughput measurements).
The flow's template_id goes into existing alignment padding, which keeps the tcp_flow_map value size at 120 bytes.
The group map's value area grows by 5120 bytes over all 16 entries.

## Stage 2 implementation decisions

Stage 2 implements generic TX, VXLAN/GENEVE RX, and IPv4/IPv6 E2E against Linux VXLAN.
The GRE checksum, routing and sequence (S) flags are rejected.
The agreed patch table has no GRE checksum kind, so a correct value cannot be produced after the length changes.
If the sequence repeats the template's fixed value, a peer that detects duplicates or reordering may drop the following packets.
For the same reason, the GTP-U S bit and the PN bit, which enables the N-PDU number, are rejected.
Until per-tunnel numbering is implemented, the S bit is not accepted; this is an exception to the rule that plugin-owned bytes are kept unconditionally.
Key bytes are kept, and TX templates for version 0 GRE, IPIP, SRv6, GTP-U and MPLS are parsed and checked.
Receiving replies in these encapsulations is left to stage 3; replies without encapsulation are accepted already in stage 2.
The SRH is limited to forms that wrap an inner IP or Ethernet packet; TCP/UDP right after the SRH is rejected because it changes the pseudo-header destination.

In shared mode the outer IPv4 ID is updated to the same per-CPU value as the inner one; otherwise the template's value is kept.
Per-flow numbering of the inner IPv4 ID is unchanged.
The checksum sum of the fixed options is precomputed in Go, which reduces register spills when BPF adds up the option bytes.
The template is copied 8 bytes at a time, and where the remainder overlaps the fixed TCP header, the engine's TCP header overwrites it afterward.
This restores the template without putting all 256 bytes on the stack.

The receive layer walk is unrolled up to 5 times (4 outer layers and the inner TCP).
The GENEVE option check is a separate function unrolled up to 41 times (with outer IPv4 and raw IPv4 GENEVE, 41 minimal options reach 254 bytes; with an inner Ethernet header, 38 options reach 256 bytes).
Where the compiler rearranges packet pointers with variable offsets and the bounds proof is lost, the data is read with a fixed-size `bpf_xdp_load_bytes`.
Outer IPv4 edits also use a fixed-size local array.
LCO is computed outward starting from the inner UDP whose checksum is already final, and does not scan the TCP payload.

## Stage 2 measurements

Compared with stage 1, packet TX/RX and regular TCP TX/RX produced identical bytecode.
Their instruction counts are 391, 176, 1088 and 1126.
Mixed TCP TX went from 2058 to 14421 instructions, and mixed TCP RX from 2221 to 17497.
The increase includes bounds checks and LCO code unrolled for the verifiers of older kernels.
The group map value size went from 320 to 632 bytes, so the value area of all 16 entries is 10112 bytes.
PPS/Gbps on a physical NIC has not been measured, and the mixed-path throughput is not estimated from instruction counts.

When every program was verified in the regular mode as well, receiver startup in the local E2E tests exceeded the 5-second wait limit.
So at application startup the 4 mixed-only programs are left out, and they are loaded additionally when the plugin response is a mixed set.
The additional load reuses the existing maps and shares the flow state and tail call targets.
`ReadCollection`, which checks kernel compatibility, still loads every program.

## veth performance comparison of PR #121 and #123 (2026-10-19)

The baseline is `fc2da82` from PR #121 and the target is `cd768be` from PR #123.
This comparison covers both stage 1 and stage 2.
Its baseline differs from that of the stage 1→2 instruction count comparison above.
The CLI and the `mixed.go` / `simpleudp.go` plugins of both commits were built with Go 1.25.5, and the BPF objects stored in each commit were used as is.

### Environment and method

The test machine was a KVM guest exposed as an AMD EPYC 7713P (32 vCPUs, 1 NUMA node) running Linux `7.0.0-38-generic`.
`/proc/cpuinfo` showed a CPU frequency of about 2 GHz in every run, but no cpufreq governor was exposed, and the host's physical CPU frequency and allocation were not controlled.
A single TX worker was pinned to CPU 4 and four workers to CPUs 4–7; other threads of the sending process were limited to CPUs 4–11 and the sink to CPUs 12–15.
No builds or tests ran locally during the measurement, and CPU information, `/proc/stat`, the load average and the process list were saved before and after each run.

Each run recreated two dedicated netns and a veth pair with 4 RX/TX queues on each end.
The sender used native XDP; the peer ran Linux TCP and `xdperf-sink -xdp-pass-dev mbrx`, which attached the peer XDP_PASS program that veth XDP_TX needs.
Addresses and MACs were fixed, and the neighbor entries were set to permanent.
UDP/5353 was dropped at INPUT in the receiving netns to avoid the load of ICMP replies and user-space UDP receive processing.
The packet figures are therefore TX pps on the generating side and do not show application-level UDP receive performance.

`--pps` was not set; batch size was 64, packet pool 128, and TCP used 4 flows, MSS 1024 and a send window of 32 segments.
Because the existing CLI validation requires `--pps` for a mixed `--duration`, each flow was given a target of 1 TiB, and SIGINT started the drain 8 seconds after the start.
Packet-only runs used `--infinite`.
The packet-only UDP frame is 74 bytes and the mixed DNS frame 71 bytes.
Mixed weights are given as packet:TCP; base_packet, VXLAN and GENEVE all used 3:1.
base_packet was Ethernet/IPv4/TCP; the tunnels carried inner Ethernet/IPv4/TCP in outer IPv4/UDP, with VNI 7, no tunnel options, and LCO for the outer UDP checksum.
No extra TCP SYN/data options were given, and the tunnels terminated at Linux VXLAN/GENEVE devices on the peer.

18 conditions were measured in 6 blocks, 108 runs in total.
The order of conditions within a block and the order of the adjacent #121/#123 runs for the same condition were randomized with seed 121123.
Warm-up runs were excluded from the aggregates, and no outliers were removed from the main measurement.
The main measurement used `kernel.bpf_stats_enabled=0`; supplementary BPF run-time measurements were made separately.

The application's log timestamps have one-second resolution, so the measurement script recorded the arrival time of each line with a monotonic clock.
Mixed pps and goodput are the final counters divided by the elapsed time from the start to the start of the drain.
Data segments/s is `(tx_data + tx_rtx) / seconds`, and goodput is `bytes_acked × 8 / seconds` (decimal Mbit/s).
The final acknowledged bytes include up to 4 windows (128 KiB) that were in flight when the drain started, and the FIN and linger time is not in the denominator.
For packet-only runs, the end of the 2^20 TX batches differs between workers, so the main table uses steady-state pps: the difference between the 1st and 7th per-second counter samples (about 6 seconds) divided by the actual elapsed time.
This aggregation rule was fixed for all packet runs partway through block 2, after the effect of the shutdown in block 1 had been seen.
Values from the final counters divided by the time until all workers finished are given as well.
The raw data of this #121/#123 comparison is not in the repository.

The paired differences in the tables are the mean over blocks of `#123 − #121` taken within each block, and the percentages are the mean of `100 × (#123 / #121 − 1)` over the pairs.
The 95% confidence interval is `mean ± 2.57058 × s / √6` (two-sided t distribution, 5 degrees of freedom), where `s` is the sample standard deviation of the paired differences.
For conditions that exist only in #123, the table gives the confidence interval of the mean; no difference from #121 is defined.
Each interval is per condition, with no correction for multiple comparisons.

### Packet TX comparison

| Condition | worker | #121 (kpps) | #123 (kpps) | Paired difference (kpps) [95% CI] | Paired difference (%) [95% CI] |
| --- | --- | --- | --- | --- | --- |
| packet only | 1 | 750.04 | 749.51 | -0.54 [-6.90, 5.83] | -0.07 [-0.92, 0.78] |
| packet only | 4 | 3010.35 | 3020.66 | 10.31 [-9.37, 29.99] | 0.34 [-0.31, 1.00] |
| mixed 3:1 | 1 | 254.91 | 248.89 | -6.02 [-17.42, 5.38] | -2.31 [-6.73, 2.11] |
| mixed 3:1 | 4 | 1402.45 | 1390.24 | -12.21 [-37.82, 13.40] | -0.86 [-2.69, 0.96] |
| mixed 1:1 | 1 | 134.09 | 134.01 | -0.08 [-3.65, 3.49] | -0.06 [-2.73, 2.61] |
| mixed 1:1 | 4 | 870.97 | 871.36 | 0.39 [-24.11, 24.89] | 0.09 [-2.70, 2.88] |

The packet-only average from the start until all workers finished (shutdown included) is shown next.

| worker | #121 (kpps) | #123 (kpps) | Paired difference (kpps) [95% CI] | Paired difference (%) [95% CI] |
| --- | --- | --- | --- | --- |
| 1 | 751.26 | 750.79 | -0.47 [-6.71, 5.77] | -0.06 [-0.89, 0.77] |
| 4 | 2876.64 | 2836.26 | -40.38 [-272.56, 191.81] | -1.15 [-9.23, 6.94] |

### TCP data transmission and goodput comparison

| Condition | worker | Data kseg/s (#121 / #123) | #121 (Mbit/s) | #123 (Mbit/s) | Paired difference (Mbit/s) [95% CI] | Paired difference (%) [95% CI] |
| --- | --- | --- | --- | --- | --- | --- |
| mixed 3:1 | 1 | 84.95 / 82.85 | 695.93 | 678.72 | -17.21 [-48.55, 14.13] | -2.43 [-6.87, 2.02] |
| mixed 3:1 | 4 | 463.44 / 460.67 | 3796.48 | 3773.83 | -22.65 [-94.48, 49.19] | -0.59 [-2.48, 1.31] |
| mixed 1:1 | 1 | 133.66 / 133.47 | 1094.97 | 1093.35 | -1.62 [-29.86, 26.62] | -0.15 [-2.75, 2.45] |
| mixed 1:1 | 4 | 760.03 / 754.21 | 6226.15 | 6178.51 | -47.64 [-210.70, 115.42] | -0.75 [-3.35, 1.86] |

The paired differences of TCP data segments/s are as follows.

| Condition | worker | Paired difference (kseg/s) [95% CI] |
| --- | --- | --- |
| mixed 3:1 | 1 | -2.10 [-5.93, 1.73] |
| mixed 3:1 | 4 | -2.76 [-11.53, 6.00] |
| mixed 1:1 | 1 | -0.20 [-3.64, 3.25] |
| mixed 1:1 | 4 | -5.82 [-25.72, 14.09] |

### base_packet and tunnels in #123

| Condition | worker | packet kpps [95% CI] | Data kseg/s [95% CI] | goodput Mbit/s [95% CI] | Startup s [95% CI] |
| --- | --- | --- | --- | --- | --- |
| base_packet 3:1 | 1 | 250.13 [243.06, 257.21] | 83.29 [80.97, 85.61] | 682.30 [663.27, 701.32] | 6.439 [6.373, 6.505] |
| base_packet 3:1 | 4 | 1393.98 [1388.67, 1399.28] | 460.90 [458.80, 463.01] | 3775.71 [3758.48, 3792.94] | 6.424 [6.378, 6.470] |
| VXLAN 3:1 | 1 | 307.40 [303.77, 311.04] | 102.32 [101.28, 103.37] | 838.23 [829.65, 846.80] | 6.424 [6.378, 6.470] |
| VXLAN 3:1 | 4 | 1629.19 [1614.72, 1643.65] | 503.28 [499.34, 507.23] | 4122.88 [4090.56, 4155.20] | 6.409 [6.365, 6.453] |
| GENEVE 3:1 | 1 | 306.31 [301.33, 311.29] | 102.03 [100.43, 103.63] | 835.85 [822.75, 848.95] | 6.459 [6.430, 6.488] |
| GENEVE 3:1 | 4 | 1623.35 [1617.49, 1629.21] | 501.94 [500.32, 503.57] | 4111.93 [4098.60, 4125.26] | 6.402 [6.337, 6.467] |

The startup time of VXLAN 3:1 with 1 worker has the same value and interval as base_packet 3:1 with 4 workers. It may be a transcription error, but the raw measurements could not be found, so it cannot be checked.

### Startup time

| Condition | worker | #121 (s) | #123 (s) | Paired difference (s) [95% CI] | Initial BPF load s (#121 / #123) | Plugin response to start s (#121 / #123) |
| --- | --- | --- | --- | --- | --- | --- |
| packet only | 1 | 2.539 | 2.536 | -0.003 [-0.045, 0.038] | 2.304 / 2.303 | 0.026 / 0.025 |
| packet only | 4 | 2.546 | 2.530 | -0.015 [-0.065, 0.034] | 2.315 / 2.301 | 0.017 / 0.015 |
| mixed 3:1 | 1 | 2.546 | 6.432 | 3.886 [3.862, 3.911] | 2.317 / 2.308 | 0.024 / 3.916 |
| mixed 3:1 | 4 | 2.545 | 6.412 | 3.867 [3.823, 3.912] | 2.317 / 2.317 | 0.018 / 3.883 |
| mixed 1:1 | 1 | 2.555 | 6.455 | 3.900 [3.835, 3.966] | 2.319 / 2.319 | 0.026 / 3.926 |
| mixed 1:1 | 4 | 2.535 | 6.422 | 3.888 [3.820, 3.956] | 2.314 / 2.311 | 0.021 / 3.894 |

### TX ratio and errors

| Condition | worker | tcp_tx_ratio #121 | tcp_tx_ratio #123 | Paired difference [95% CI] |
| --- | --- | --- | --- | --- |
| mixed 3:1 | 1 | 0.24996 | 0.24975 | -0.00022 [-0.00069, 0.00025] |
| mixed 3:1 | 4 | 0.24837 | 0.24889 | 0.00051 [0.00024, 0.00079] |
| mixed 1:1 | 1 | 0.49921 | 0.49899 | -0.00022 [-0.00103, 0.00058] |
| mixed 1:1 | 4 | 0.46604 | 0.46396 | -0.00208 [-0.01133, 0.00717] |

| #123 condition | worker | tcp_tx_ratio [95% CI] |
| --- | --- | --- |
| base_packet 3:1 | 1 | 0.24980 [0.24951, 0.25010] |
| base_packet 3:1 | 4 | 0.24848 [0.24805, 0.24891] |
| VXLAN 3:1 | 1 | 0.24974 [0.24934, 0.25014] |
| VXLAN 3:1 | 4 | 0.23601 [0.23534, 0.23668] |
| GENEVE 3:1 | 1 | 0.24987 [0.24963, 0.25011] |
| GENEVE 3:1 | 4 | 0.23618 [0.23585, 0.23650] |

Across all 108 runs, total retransmissions were 0, total dispatch errors 0, and total packet errors 0.
In every run with TCP, the 4 flows finished normally, and the bytes received by the sink matched the bytes acknowledged on the sending side.

`tcp_tx_ratio` is `tcp_tx / (tcp_tx + packet_tx)` and does not include replies sent from the TCP RX side.
Weights allocate TX opportunities, so when TCP cannot send, for example while waiting for the window, the actual TX ratio falls below the configured ratio.
Some conditions show higher goodput through a tunnel than without encapsulation, but these values include Linux ACK, GRO and veth processing.
The comparison does not show that building the tunnel headers is itself cheap.

### Supplementary measurements of BPF load and run time

The main startup table covers process start to the start of transmission, including WASM, map setup, the verifier and JIT.
"Initial BPF load" is the observed interval from `calculated diff_map size` to `xdperf xdp code loader initialized`.
"Plugin response to start" runs from the response log line to the start of transmission and includes the additional load of the mixed-only programs in #123.
Neither is pure verifier CPU time.

Separately from the main measurement, each combination was started once under `strace -f -T -e trace=bpf`, and the elapsed times of `BPF_PROG_LOAD` were summed.
Packet only took 2.292 s for #121 and 2.284 s for #123; mixed 3:1 took 2.304 s and 6.240 s.
In #123, loading mixed TCP RX took 2.070 s and mixed TCP TX 1.846 s, which is consistent with the startup increase of about 3.9 s seen in the main measurement.
This breakdown is syscall time (verification and JIT included) and is a diagnostic value separate from the 6-repetition startup table.

The post-load instruction counts and JIT sizes from `bpftool prog show` were as follows.
These are values after the kernel's rewriting, so they are not directly comparable with the compile-time instruction counts above.

| Program | #121 instructions / JIT bytes | #123 instructions / JIT bytes |
| --- | --- | --- |
| packet TX | 447 / 2159 | 447 / 2159 |
| packet RX | 188 / 853 | 188 / 853 |
| regular TCP TX | 1108 / 5233 | 1110 / 5242 |
| regular TCP RX | 1150 / 5342 | 1150 / 5342 |
| mixed TX dispatch | 474 / 2307 | 474 / 2307 |
| mixed TCP TX | 1148 / 5435 | 14474 / 80054 |
| mixed RX dispatch | 85 / 538 | 61 / 387 |
| mixed TCP RX | reuses regular TCP RX | 17559 / 95267 |

The BPF tags of packet TX/RX, regular TCP RX and mixed TX dispatch were the same in both commits.
The 2-instruction difference in regular TCP TX comes from stage 1 being part of this comparison; keep it apart from the record that stage 1→2 left it identical.
In both commits, mixed TCP TX and RX each go through one tail call from dispatch; in #123, RX switches to a dedicated program.
Mixed packet TX takes 3 tail calls, dispatch → packet TX → checksum → diff/recalc, the same in both commits.

In separate 3-second runs with `kernel.bpf_stats_enabled=1`, `run_time_ns / run_cnt` was read about 2 seconds after the start.
Each cell is a single supplementary measurement and is not used for confidence intervals or significance tests.

| Condition | worker | TX dispatch ns/call (#121 / #123) | RX dispatch ns/call (#121 / #123) |
| --- | --- | --- | --- |
| mixed 3:1 | 1 | 429.5 / 407.9 | 320.1 / 430.7 |
| mixed 3:1 | 4 | 405.1 / 409.3 | 377.6 / 503.6 |
| mixed 1:1 | 1 | 497.5 / 511.6 | 273.1 / 396.4 |
| mixed 1:1 | 4 | 471.4 / 464.1 | 349.6 / 450.5 |

These times are per top-level invocation, tail call targets included.
TX is an average over a mix of packet, TCP and opportunities that send nothing, so it should not be read as the time of the TCP builder alone.
Likewise, `run_cnt=0` for programs reached directly by tail call does not mean they did not run.
The supplementary measurement shows an increase in RX time, but this alone is not used to identify the cause of the goodput in the main measurement.

### Interpretation and reproduction data

In this environment, the 95% confidence intervals of all comparisons of steady-state packet TX and mixed packet/TCP include 0, and no significant throughput drop was detected.
The largest mean drop in mixed TCP goodput is −2.43%, at 3:1 with 1 worker.
Its interval, [−6.87%, +2.02%], is wide, so it cannot be concluded that there is no 5% drop under this condition.
For goodput in the other mixed conditions and for steady-state packet TX, the lower bounds of the intervals were above −5%.
The startup increase of about 3.9 s was detected, and the load time of the mixed TCP programs was the main cause.
Because no significant throughput drop was detected, no data path changes were made as a result of this measurement.

The 1-minute load average before and after the measurement was 2.59 to 6.22 (the measurement itself included), and the maximum steal ratio summed over all CPUs across the run intervals was about 0.021%.
These results apply only to 4 flows with the MSS/window above, on veth with Linux TCP.
They do not guarantee the same performance on physical NICs, with many flows, or with other payloads or tunnel layering.

For this #121/#123 comparison, the aggregate tables in this page remain, but the raw logs, the CSV of the 108 runs, the measurement scripts and the binaries are not stored in the repository.
Temporary locations outside the repository are not given as permanent references.
The CSVs for [startup time](benchmarks/mixed-startup/README.md), [receive tunnels](benchmarks/tcp-rx-tunnels/README.md) and [payload](benchmarks/tcp-flow-payload/README.md) described later belong to other comparisons and do not replace these 108 runs.
At the time, all 108 runs passed the consistency check and the hash check of the compared binaries, but the results cannot be rechecked from the aggregates in this page alone.

## Stage 3 pre-implementation plan

The baseline is `ad72a7f` on `perf/mixed-startup`.
The declared length of each layer of a received frame is checked, SRv6, GTP-U, GRE, IPIP and MPLS are stripped in turn, and the 5-tuple of the inner TCP is matched.
Outer addresses, the GRE key, MPLS labels, the GTP-U TEID and the SRH segment list are not used for matching.
Replies with an encapsulation different from TX, with a different SRH length, or IPv4/IPv6 replies whose encapsulation was removed on the way are accepted too.
The parse limits stay at the existing TCP offset of 236 bytes and 4 outer IP layers; MPLS allows up to 8 labels and GTP-U up to 8 extension headers.
Unsupported formats, bounds violations, fragments and exceeded limits leave the flow state unchanged.

For the SRH, Routing Type 4, Hdr Ext Len, Last Entry and Segments Left are checked for consistency, and the inner IP or Ethernet is parsed.
An SRH attached to TCP's own IPv6 header stays out of scope, as before.
GRE version 0 is accepted with or without a key; checksum, routing and sequence are out of scope.
MPLS is walked to the bottom of stack, and the IP version right after it selects IPv4 or IPv6.
For GTP-U, the GTPv1-U G-PDU and declared length are checked, and the common optional fields that come with E/S/PN and the chain of extension headers are skipped.
Received S/PN are not used to match the inner TCP, and are accepted on RX independently of TX.
The structures follow [RFC 8754](https://www.rfc-editor.org/rfc/rfc8754.html), [RFC 2890](https://www.rfc-editor.org/info/rfc2890/) and [3GPP TS 29.281](https://www.etsi.org/deliver/etsi_TS/129200_129299/129281/16.02.00_60/ts_129281v160200p.pdf).

Numbering of GRE sequence and GTP-U S/PN on TX is not part of this change.
It would need numbering across TX, retransmissions and RX replies of several flows and CPUs sharing the same tunnel, and the current per-flow counters cannot express an order for the whole tunnel.
A change that adds shared state and synchronization to the TX hot path is kept apart from extending RX parsing, and those settings stay rejected as before.

The feature selection of job A's TX and RX reply builders is kept.
The idea of limiting RX tunnels based on the TX template is not adopted, because it would break the requirement to accept asymmetric paths.
Instead, protocol-specific handling is split into BPF subprograms that are called only when the matching received header is detected.
Regular packet mode and `--tcp` do not load mixed RX at all, so their instructions and load order stay the same.
The verifier load of mixed RX is measured, and if unrolling increases the state count, the function boundaries of the parse layers are revisited.

Tests feed SYN/ACK, data ACKs and FIN in each format through BPF_PROG_RUN and check state transitions, re-encapsulated replies and checksums.
They also cover different SRH lengths, GRE with and without a key, multiple MPLS labels and IPv6, GTP-U extension headers and S/PN, nesting of different tunnel types, invalid lengths and truncation.
Against Linux peers, ip6tnl/seg6, gre/gretap/ip6gre, an MPLS router/lwtunnel and, if available, the gtp module are used, and the number of completed flows and the sink's received bytes are checked.
For features that are not available, the outcome is recorded, and the PR states what BPF_PROG_RUN covers instead.
The PR is created after the full sudo race tests, examples E2E, lint and OCR are done, and Copilot and CI are followed to the end.

Performance uses the same paired comparison method as the existing mixbench.
Startup time and the existing unencapsulated/VXLAN/GENEVE performance are measured in 6 or more pairs, and the mean paired difference and a two-sided 95% CI from the t distribution are recorded.
At measurement time, the aggregates are recomputed from the per-run values, and equivalence is not claimed when a difference is unclear.
What material remains and the limits on rechecking are described in the stage 3 measurements.

### Stage 3 implementation decisions

The first implementation, which unrolled every branch into each IP layer, exceeded the verifier's limit of 1 million verified instructions.
Parsing of one layer was moved into `tcp_parse_layer`, a global BPF subprogram that is verified on its own, and the caller was changed to walk up to 5 layers.
No extra maps or tail calls are used, and the programs loaded for regular packet and regular TCP stay the same.
The mixed RX entry point also routes the new EtherTypes and IP protocols to the parser.

On GTP-U receive, the spare bit and an unused Next Extension Header value when E=0 are ignored.
This is kept apart from the strict checks on TX templates and follows the receive rules of TS 29.281.
BPF_PROG_RUN checks positive cases for receiving with S/PN, 8 extension headers, 8 labels, 4 outer IP layers and a TCP offset of 236 bytes, and each of these one past its limit.
Each valid frame is also truncated at every byte boundary, and the test checks that the whole flow struct stays unchanged.

For SRv6 with a Linux peer, IPv4 is terminated with End.DX4 and IPv6 with End.DT6 and local table 255.
The initial setup with the main table did not deliver the inner IPv6 destination locally, so TCP did not complete; the setup was changed to look up the local route of the termination address.
Replies are generated with a seg6 lwtunnel with 1 segment and 2 segments, and bare IP replies are checked as a separate case.
IPv6 GRE/IPIP use `encaplimit none` so that no generic Destination Options, which are out of scope here, are added.
The GTP-U IPv6 PDP registers the /64 prefix that the kernel requires, and the actual TCP addresses are matched through the regular inner 5-tuple.

A version that passed all existing packets to the per-layer global function showed a lower TX rate for existing cases in a short warm-up run before the formal measurement.
It was a single pair run in parallel with other tests, so it is not used to estimate a performance difference, but it led to considering a design without the function calls added to the existing path.
The final design keeps the existing bare/VXLAN/GENEVE walk as one global subprogram and moves to the generic per-layer walk only when a new format is detected.
RX support is not removed based on the known TX templates; branching on the received headers keeps the number of calls on the existing path the same.
Formats that both walkers accept are tested with the existing maximum GENEVE length and mixed-nesting tests.
Warm-up runs of the version that handled everything with the per-layer walk and of the final design were not mixed into the formal measurement.
The raw data of the warm-up runs was not kept.

In CI on Linux 6.1/6.6, calling the extended walker directly from the existing walker used 544 bytes of stack in total and was rejected by the 512-byte limit.
It was changed so that, on detecting a new format, the existing walker returns to its caller, releasing its frame, and the extended walker is called after that.
Load and BPF_PROG_RUN are tested on every kernel of the existing CI, not only on new kernels.


## Stage 3 measurements

### Environment and paired comparison

The baseline is `ad72a7f` and the change is `9277b88`, both built with Go 1.25.5.
Linux veth was used on a 32-vCPU KVM VM running Linux `7.0.0-38-generic` that exposes an AMD EPYC 7713P.
Packet-only, and mixed packet:TCP=3:1 with an unencapsulated template, VXLAN and GENEVE, were each measured for 8 seconds with 1 and 4 workers.
TCP used 4 flows, MSS 1024, window 32, and LCO for the outer UDP checksum.
TX CPUs were pinned to 4 or 4 to 7 and the sink to 12 to 15; within 6 blocks the order of conditions and of base/head was randomized, and each pair ran back to back.
All 96 runs completed; packet/dispatch errors were 0, and in the mixed runs the acknowledged bytes matched the sink's received bytes.
BPF runtime counters were disabled during the measurement, and no builds or tests ran in parallel.

The paired difference in the table is the mean of `head - base` per block, and the paired change rate is the mean of `100 * (head / base - 1)`.
The two-sided 95% CI comes from the sample standard deviation of the 6 pairs and the t distribution (5 degrees of freedom, coefficient 2.570581835636305).
No outliers were removed and no multiple-comparison correction was applied.
Startup time was measured with a monotonic clock from process start to the arrival of the start-of-transmission log line.
Steady-state packet Mpps comes from the first 6 intervals of the statistics log, and TCP goodput from the final acknowledged bytes and the time from the start of transmission to the start of the drain.

| Condition | worker | Metric | base mean | head mean | Mean paired difference [95% CI] | Paired change % [95% CI] |
|---|---:|---|---:|---:|---|---|
| geneve | 1 | TCP Mbps | 844.944 | 823.569 | -21.376 [-57.450, 14.699] | -2.58 [-7.00, 1.84] |
| geneve | 1 | Startup ms | 5282.201 | 4228.057 | -1054.143 [-1096.970, -1011.317] | -19.95 [-20.64, -19.27] |
| geneve | 4 | TCP Mbps | 3995.121 | 3951.304 | -43.816 [-203.086, 115.453] | -1.21 [-5.58, 3.15] |
| geneve | 4 | Startup ms | 5287.761 | 4242.626 | -1045.135 [-1117.943, -972.327] | -19.75 [-20.63, -18.87] |
| packet | 1 | Steady Mpps | 0.749 | 0.751 | 0.001 [-0.002, 0.005] | 0.18 [-0.30, 0.66] |
| packet | 1 | Startup ms | 2551.278 | 2972.224 | 420.946 [-692.960, 1534.852] | 16.67 [-27.38, 60.73] |
| packet | 4 | Steady Mpps | 3.019 | 3.028 | 0.009 [-0.031, 0.049] | 0.31 [-1.02, 1.64] |
| packet | 4 | Startup ms | 2572.550 | 2555.531 | -17.019 [-59.999, 25.962] | -0.65 [-2.31, 1.01] |
| template | 1 | TCP Mbps | 674.724 | 675.993 | 1.269 [-25.738, 28.275] | 0.29 [-3.76, 4.34] |
| template | 1 | Startup ms | 4715.642 | 3665.244 | -1050.398 [-1165.103, -935.693] | -22.24 [-23.81, -20.66] |
| template | 4 | TCP Mbps | 3662.303 | 3765.803 | 103.500 [-240.722, 447.721] | 3.71 [-7.77, 15.19] |
| template | 4 | Startup ms | 4692.362 | 3660.405 | -1031.957 [-1121.659, -942.256] | -21.97 [-23.36, -20.58] |
| vxlan | 1 | TCP Mbps | 839.822 | 844.156 | 4.334 [-10.162, 18.829] | 0.53 [-1.20, 2.25] |
| vxlan | 1 | Startup ms | 5255.291 | 4248.467 | -1006.824 [-1078.096, -935.552] | -19.14 [-20.02, -18.27] |
| vxlan | 4 | TCP Mbps | 4119.759 | 4089.073 | -30.685 [-44.334, -17.037] | -0.74 [-1.07, -0.42] |
| vxlan | 4 | Startup ms | 5284.011 | 4278.529 | -1005.482 [-1039.943, -971.022] | -19.04 [-19.80, -18.27] |

### Interpretation and test coverage

Mixed TCP startup became about 1.0 to 1.1 s shorter in every condition, and the CIs of the paired differences did not include 0.
The static instruction count of mixed RX grew from 22,755 to 24,337, but the design has the verifier check it as per-layer global subprograms.
This startup measurement alone cannot separate verifier time from other load work, so the cause of the reduction is not stated as certain.
Packet-only startup has a single run of about 5.1 s in head with 1 worker, so its CI is wide.
This value was not excluded from the aggregates either.

With VXLAN and 4 workers, TCP goodput changed by −0.74% on average (95% CI [−1.07%, −0.42%]) and mixed packet pps by −0.69% [−1.25%, −0.12%].
A small drop was detected under this condition, but this veth measurement also includes Linux TCP and ACK processing, and the effect of the RX parser alone was not isolated.
The CIs of the other TCP goodput values and of packet-only steady-state pps included 0.
For GENEVE with both worker counts and for the unencapsulated template with 4 workers, the lower CI bound is below −5%, so this measurement cannot conclude that performance is equivalent.
Throughput on physical NICs, with many flows, and for the newly supported tunnels has not been measured.
The static BPF instruction sequences of regular packet, regular TCP, the TCP server and mixed TX matched the baseline, so no extra parsing was added to those paths.

The full sudo race tests, the initialization test and lint passed on the implementation commit.
With the final changes that keep the existing walk and fix the stack, all 13 examples scenarios were rerun, and all passed.
Against Linux peers, all 22 cases with inner IPv4/IPv6 (gre, gre-key, gretap, ip6gre, ipip/SIT, ip6tnl, SRv6 with 1 segment / 2 segments / bare reply, MPLS and GTP-U) completed 4 flows each and received 77,830 bytes.
On this host nothing was skipped for missing features, and nothing fell back to BPF_PROG_RUN only.
Extension headers, limit boundaries, invalid lengths and truncation at every byte boundary were tested additionally with BPF_PROG_RUN.
After the stack fix, [BPF CI](https://github.com/takehaya/xdperf/actions/runs/39294979917) passed on every target: Linux 6.1, 6.6, 6.12, 6.18, 7.0, 7.1 and 7.2-rc2.

### Raw data and recomputation

Git keeps [summary.csv](../ja/benchmarks/tcp-rx-tunnels/summary.csv), [verify.py](../ja/benchmarks/tcp-rx-tunnels/verify.py) and [report.py](../ja/benchmarks/tcp-rx-tunnels/report.py).
Raw logs, per-run rows, run order, environment, build information and measurement scripts were not kept.
The original working directory has been deleted, so the recheck from raw.csv, derived.csv and schedule.json that verify.py needs is not possible now.
report.py can generate the table from the committed summary.csv, but it does not recheck consistency with the raw data.
The remaining material and the scripts' inputs are listed in the [measurement README](benchmarks/tcp-rx-tunnels/README.md).


## Stage 4 implementation spec

### Dedicated entry points and per-flow source IPs

Only sets that include `timestamps` or a nonzero `payload_pattern` load the extended mixed TCP TX/RX entry points.
Sets without them and all-zero patterns use the existing entry points.
The regular TCP and packet-only entry points never call the extended builder or the payload generator.
A set that uses only variable_params is also handled by the existing mixed entry points.

Entries 0 to 15 of `tcp_template_map` hold the per-group templates; nothing rebuilds this map according to the number of flows.
The inner source IPs and pseudo-header sums determined by `variable_params` are deduplicated within the group and registered in `tcp_src_ip_map`.
If `src_ip_id` is 0, the template's `cfg.src_ip` is used; otherwise an extra lookup gets the source IP and pseudo-header sum.
Payload patterns live in the 16-entry `tcp_payload_map` and are shared through the template's `payload_id`.
drain/abort is applied to both the per-group settings and the global settings.

### Plugin settings and limits

The following example shows the extra fields of a TCP variant, for a base_packet whose inner IPv4 header comes right after Ethernet.
variable_params goes directly under the variant, not inside tcp_flow.

```json
{
  "variable_params": [
    {
      "byte_start": 26,
      "byte_size": 4,
      "byte_range": {"start": 3221225995, "end": 3221225998},
      "pattern_type": "sequential"
    }
  ],
  "tcp_flow": {
    "timestamps": true,
    "payload_pattern": "ASP+",
    "flows": [{"bytes": "4097"}, {"bytes": "65539"}]
  }
}
```

A subrange of the inner source IP is specified in network byte order, as in the existing SDK.
byte_size can be 1, 2, 4, 6 or 8; out-of-range values, overlaps and undefined pattern_type values are rejected.
sequential advances in flow order and wraps at the end of the range; mixed draws a value per flow at startup.
Startup is also refused if a generated address is unspecified or multicast.
Only the source address can change, so the destination given by base_packet stays the same.

The 12 bytes of Timestamps are added at the start of the SYN and regular options.
Together with the 8 bytes of MSS/WS, this leaves at most 20 bytes for user SYN options and at most 28 bytes for regular options.
If the peer refuses Timestamps, they are not added to later options, but the 12 bytes reserved in the local MSS are not given back.
No dynamic RTO estimation from RTT is added; the existing retransmission timer is used.

The payload is a repeating sequence indexed by stream_offset; the low 32 bits of the TCP sequence number are not reused as the pattern position.
An odd-length pattern is extended to two repetitions to get an even period, and the byte phase of the start position is corrected when the partial sums are used.
After the TCP builder returns, the outer IP/UDP patches run, followed by the payload write with bpf_loop in 16-byte units.
This keeps the stack frames of the builder, the encapsulation patching, the write and the callback from stacking up together more than needed, and stays within the 512-byte limit.
`bpf_loop` is a helper the existing packet checksum path already uses, so it adds no new minimum kernel requirement.

The [additional E2E tests](../../examples/tcp-payload/README.md) run against Linux TCP over both IPv4 and IPv6: agreed, not agreed, pattern, per-flow IP, combined, and combined under ACK loss.
The receiver checks every byte regardless of where recv splits the data, and checks that 4 flows complete and 77,830 bytes arrive.
Patterns inside tunnels, Timestamps, LCO, and go-back-N and RTO retransmissions are tested with BPF_PROG_RUN.

BPF_PROG_RUN tests covered PAWS rejection of old timestamps and missing timestamps, 32-bit wrap on the peer and sender sides, suppression of old time observations, FIN and the final ACK, and data/FIN when not agreed.
The expiry boundary of TS.Recent after 24 days was not run directly on this host with a controlled clock, and remains untested.


### Stage 4 local testing

`make test` (sudo, race) with Go 1.25.5 passed for all packages.
All 14 examples, the initialization test and lint passed too.
The new Timestamps boundary tests were rerun with sudo race in addition to the full run.
OCR ran independent reviews by 2 principal and 2 quality reviewers, and they reported 0 implementation bugs.
To address gaps in clock testing, tests for FIN, the final ACK, data/FIN when not agreed, clamping of old observations and wrap of the sent TSval were added; the direct test of 24-day expiry remains undone, as noted above.

At the time of the stage 4 measurement, the flow value size had grown from 120 to 136 bytes, which added 1,048,576 bytes to the value area of 65,536 entries.
The value area of the per-group pattern map was 1,544 × 16 = 24,704 bytes.
At the time these areas were allocated even in modes that did not use them, and they were included in the startup comparison.
At the time the 632-byte template was expanded per flow. To estimate current memory use, compute the per-group `tcp_template_map` and the per-source-IP `tcp_src_ip_map` separately.


### Stack fix for Linux 6.1/6.6

In the first early CI run, combining the existing mixed RX with multi-layer encapsulation patching brought the cumulative stack to 544 bytes, which the 512-byte limit of older kernels rejected.
The values for Timestamps and patterns were separated from the existing action, RX input and RX reply, so that this stack is not allocated when the features are unused.
The outer patching of the extended builder also runs after returning to the caller, and for the shared IPv4 ID, the value the builder assigned is passed to separate state and kept there.
For the regular packet, regular TCP and existing mixed TCP entry points, the instruction counts of the ELF functions came out the same as the baseline.

Because of this CI failure, the first performance measurement was stopped partway and excluded from the formal aggregates.
The raw data of the stopped preliminary measurement was not kept.
It was not stopped because of what the performance figures showed; after the fix, the same 6 pre-specified blocks are run from the beginning.

In the next check on the same older kernels, the bound on l4 was lost after a helper call, and direct writes of the options were rejected too.
Explicit range constraints that do not change the values were added to the option position, whose valid values go up to 268, and to the inner IP position, which goes up to 216.
For tunnel ACKs from the extended RX, length, TSecr, LCO and shared/per-flow IPv4 ID were also tested additionally.


## Stage 4 measurements

### Environment and paired comparison

The baseline is `9117909` (`feat/tcp-flow-rx-tunnels`) and the change is `9e9e9d2`, both built with Go 1.25.5.
Linux veth was used on a 32-vCPU KVM VM running Linux `7.0.0-38-generic` that exposes an AMD EPYC 7713P.
Five conditions (packet-only, the existing mixed packet:TCP=3:1 (mixed31), the unencapsulated template, VXLAN and GENEVE) were each measured for 8 seconds with 1 and 4 workers.
The comparison used existing traffic without the new features: TCP with 4 flows, MSS 1024, window 32, batch 64, pool 128, and LCO for the outer UDP checksum.
Worker CPUs were pinned to 4 or 4 to 7, other threads of the sending process to 4 to 11, and the sink to 12 to 15.
Seed 121123 randomized the order of conditions and of base/head in each block, and the 2 runs of each pair ran back to back.
All 6 pre-specified blocks, 120 runs in total, were completed, and no outliers were excluded.
No local builds or tests ran in parallel during the measurement, and BPF runtime counters were disabled.

The paired difference in the table is the mean of `head - base` per block, and the paired change rate is the mean of `100 * (head / base - 1)`.
The two-sided 95% CI comes from the sample standard deviation of the 6 pairs and the t distribution (5 degrees of freedom, coefficient 2.570581835636305), with no multiple-comparison correction.
Startup time was measured with a monotonic clock from process start to the arrival of the start-of-transmission log line.
Steady-state packet Mpps comes from the first 6 intervals of the statistics log, and TCP goodput from the final acknowledged bytes and the time from the start of transmission to the start of the drain.
Startup time also includes the growth of the flow state and pattern map described above.

| Condition | worker | Metric | base mean | head mean | Mean paired difference [95% CI] | Paired change % [95% CI] |
|---|---:|---|---:|---:|---|---|
| geneve | 1 | TCP Mbps | 843.240 | 843.941 | 0.701 [-15.482, 16.884] | 0.10 [-1.81, 2.01] |
| geneve | 1 | Startup ms | 4226.845 | 4225.248 | -1.597 [-46.533, 43.338] | -0.04 [-1.10, 1.03] |
| geneve | 4 | TCP Mbps | 4092.193 | 4114.038 | 21.845 [-2.540, 46.230] | 0.53 [-0.06, 1.13] |
| geneve | 4 | Startup ms | 4211.937 | 4230.249 | 18.311 [-45.344, 81.967] | 0.44 [-1.07, 1.95] |
| mixed31 | 1 | TCP Mbps | 676.637 | 674.416 | -2.220 [-36.220, 31.780] | -0.21 [-5.16, 4.75] |
| mixed31 | 1 | Startup ms | 3654.892 | 3678.055 | 23.163 [-74.415, 120.741] | 0.64 [-2.02, 3.30] |
| mixed31 | 4 | TCP Mbps | 3777.208 | 3784.927 | 7.719 [-18.251, 33.688] | 0.21 [-0.48, 0.90] |
| mixed31 | 4 | Startup ms | 3638.759 | 3654.165 | 15.406 [-52.992, 83.803] | 0.43 [-1.42, 2.29] |
| packet | 1 | Steady Mpps | 0.751 | 0.744 | -0.007 [-0.015, 0.002] | -0.86 [-2.01, 0.28] |
| packet | 1 | Startup ms | 2577.000 | 2564.686 | -12.314 [-80.541, 55.912] | -0.43 [-3.04, 2.17] |
| packet | 4 | Steady Mpps | 3.029 | 3.027 | -0.002 [-0.027, 0.023] | -0.07 [-0.90, 0.76] |
| packet | 4 | Startup ms | 2534.995 | 2534.404 | -0.591 [-25.264, 24.082] | -0.01 [-0.99, 0.97] |
| template | 1 | TCP Mbps | 682.929 | 683.376 | 0.447 [-27.384, 28.277] | 0.11 [-3.93, 4.16] |
| template | 1 | Startup ms | 3649.746 | 3629.353 | -20.393 [-103.270, 62.483] | -0.52 [-2.80, 1.75] |
| template | 4 | TCP Mbps | 3809.390 | 3774.557 | -34.833 [-110.013, 40.347] | -0.89 [-2.81, 1.03] |
| template | 4 | Startup ms | 3651.928 | 3621.929 | -29.999 [-81.397, 21.398] | -0.81 [-2.21, 0.58] |
| vxlan | 1 | TCP Mbps | 840.129 | 836.836 | -3.292 [-14.960, 8.375] | -0.38 [-1.79, 1.02] |
| vxlan | 1 | Startup ms | 4216.407 | 4249.918 | 33.510 [-26.644, 93.664] | 0.80 [-0.64, 2.23] |
| vxlan | 4 | TCP Mbps | 4130.950 | 4109.050 | -21.900 [-45.997, 2.196] | -0.53 [-1.11, 0.05] |
| vxlan | 4 | Startup ms | 4191.425 | 4231.433 | 40.008 [-6.719, 86.735] | 0.96 [-0.16, 2.08] |

For throughput and startup time in all 10 conditions, the CIs of the paired differences include 0, and no significant drop or increase was detected.
However, the change-rate CI of mixed31 TCP goodput with 1 worker is wide, -5.16 to 4.75%, so this does not prove equivalence.
The goodput of the template with 4 workers and the startup time of VXLAN with 4 workers have negative and positive point estimates respectively, but each CI of the paired differences includes 0.
Throughput with the features enabled and performance on physical NICs were not measured in this comparison.

Packet/dispatch errors were 0 in every run.
In each of the 96 mixed runs, 4 flows completed, and the acknowledged bytes, the total in the flow CSV and the sink's received bytes matched.
Generation failures, abnormal exits, retransmission give-ups and FIN_WAIT2 timeouts were also 0.

### Testing and where the data is kept

For the final implementation, [sudo race and build CI](https://github.com/takehaya/xdperf/actions/runs/39308590265), [lint](https://github.com/takehaya/xdperf/actions/runs/39308590399) and [BPF regeneration](https://github.com/takehaya/xdperf/actions/runs/39308590294) passed.
The [BPF kernel matrix](https://github.com/takehaya/xdperf/actions/runs/39308590503) passed on every entry: Linux 6.1, 6.6, 6.12, 6.18, 7.0, 7.1 and 7.2-rc2.
Why early CI failed twice on older kernels, and the fixes, are recorded above.
Besides all 14 examples passing, the 12 conditions of the additional E2E tests passed on the final binary.
When the additional E2E tests were started at the same time as all examples, a shared PID file location interfered and one condition failed, so the location was separated and the tests were rerun on their own.

The small aggregates are in [summary.csv](../ja/benchmarks/tcp-flow-payload/summary.csv), and the check code is in [verify.py](../ja/benchmarks/tcp-flow-payload/verify.py).
The check at the time confirmed the coverage and run order of the 120 runs, flow completion and byte counts, final errors, and the paired differences and CIs.
Raw logs, raw/derived CSVs, run scripts, binaries, hash records, the stopped preliminary measurement, and test and examples logs were not kept.
The original working directory has been deleted, and the paired differences and CIs cannot be recomputed from the summary CSV alone.
For the inputs the check code needs and the remaining material, see the [measurement README](benchmarks/tcp-flow-payload/README.md).

## Counting mixed RX match failures (job E, pre-implementation plan)

No diagnostic branches or writes are added to parsing and matching of normal replies.
Only the existing unmatched path of `xdp_rx_tcp_mixed` calls a separate cold function, which parses the packet again and classifies it.
DROPs for an invalid TCP header after matching are also counted only in that failure branch.
The instruction sequences of the existing packet, standalone `--tcp`, TCP server and mixed TX stay the same.

The classes are an array in a separate one-element PERCPU_ARRAY (`mixed_rx_stats_map`), and each frame increments exactly one of the following, once.

| Log name / OTLP reason | Meaning |
| --- | --- |
| `rx_parse_failed` / `parse_failed` | TCP is not reached. Includes unsupported formats, parse depth or offset limits, length mismatches, IPv4 options, fragments and the like |
| `rx_port_outside` / `port_outside` | TCP is reached, but the destination port is outside the configured flow range |
| `rx_tuple_mismatch` / `tuple_mismatch` | The destination port is within the flow range, but the version, addresses, source port or another field does not match, so no flow matches |
| `rx_neighbor` / `neighbor` | Outer or inner ARP / IPv6 ND (ICMPv6 type 133–137) |
| `rx_other` / `other` | Regular non-TCP traffic (regular UDP, ICMP and so on) |
| `rx_invalid_tcp` / `invalid_tcp` | Dropped after matching by the format checks on the TCP header length, IP length or Timestamp option |

Returning detailed reasons for `parse_failed` from the existing parser would also affect the return value handling and instruction sequence of the normal path.
This change gives priority to that constraint and lumps the detailed reasons together.
The re-parse on the failure path reuses the existing layer parser, and also identifies ARP/ND at the innermost layer and regular non-TCP traffic.
Telling invalid packets from unsupported formats has limits, so these values alone do not prove that XDPerf replies were lost.
The existing tail call that receives regular UDP and the PASS/DROP/TX behavior stay the same.

Go sums over all CPUs and reports the result in the mixed final statistics and the `xdperf.mixed.rx` ObservableCounter (`reason` attribute, unit `{packet}`).
Outside mixed mode this metric is not registered.
`tuple_mismatch > 0` at exit produces a warning; the run itself does not exit with an error.
The user documentation describes each class and the order in which to check port conflicts, addresses/NAT, peer settings, unsupported tunnels and MTU.

Tests use BPF_PROG_RUN to check every class and normal matching, inner and outer ARP/ND, IPv4/IPv6, each match field, and invalid lengths.
A `tuple_mismatch == 0` check is added to the normal E2E runs of the existing examples.
BPF objects from before and after the change, built with the same compiler, are compared to verify the instructions of every regular-mode program and of the normal RX path (except for relocated branch targets).
#125 is pushed after the full sudo race tests, examples, lint and OCR by several reviewers.
After merging into #126, the merged diff gets OCR and testing as well, and Copilot and CI are completed on both PRs. The PRs themselves are not merged.
No performance measurement is made.
Git keeps the [script that checks the normal instruction sequence](../../scripts/check_mixed_rx_bytecode.go) and the documentation.
The test logs and comparison objects from that time were not kept.

### Implementation note: the cold branch for invalid TCP

With LLVM 22, merely adding a C counter call to the invalid-TCP return changed register allocation and spills across the whole function.
Steering with fixed registers or empty asm could not guarantee an exact match of the normal path either, and would be hard to maintain, so it was not adopted.
On the other hand, with only a void function call on the unmatched path, the normal path matched exactly except for relocated branch targets.
So the existing C branch for invalid TCP is left unchanged, and at mixed program load time only the targets of its three length-check branches are redirected to a dedicated block.
The dedicated block calls the existing PERCPU increment function and returns DROP. No instructions are inserted in the normal path.
The BTF source lines, the kind and number of branch instructions, and the shared old branch target are checked, and if the structure changes, for example after a compiler update, this is an explicit error.
This is limited to the same place as the existing pre-load processing of the mixed programs (setting per-feature constants), and is applied when loading the collection for a run and when loading the mixed programs.
Code that loads the raw `LoadBpf()` spec by hand must call `PrepareMixedRXDiagnostics` explicitly.
The check against the old object also compares the result after this load-time processing.

Outer ARP/ND and the like also enter the classification function from the dispatcher's PASS.
The existing instruction sequence that dispatches regular TCP from the dispatcher stays the same, and the tail call target does not count twice.


### Job E test results

The LLVM 22 objects from before (`9117909`) and after the change were compared.
`scripts/check_mixed_rx_bytecode.go` compares the control flow and instruction operands of the normal path on the spec after load-time instrumentation.
Only relocated branch targets are allowed; register numbers, stack slots, map references and call targets are all compared.

| Compared | little endian | big endian |
| --- | --- | --- |
| packet, standalone TCP, TCP server, mixed TX (11 programs) | all bytes match | all bytes match |
| normal path of mixed TCP RX and all callees | 22,864 instructions match (9 functions) | 22,840 instructions match (9 functions) |
| normal path of the dispatcher | 70 instructions match | 70 instructions match |

The classification test runs 36 frames both directly through RX and through the dispatcher, and checks the change in each counter and the existing action.
When an invalid length and a tuple mismatch coincide, the cold classifier checks the length first and counts the frame as `parse_failed`.
Invalid TCP after a match goes to its own `invalid_tcp`.
For OTLP, the tests check the attributes and cumulative values of every reason, monotonicity, skipping the observation when a read fails, and saturation of values.
Each value in the exit log and the `tuple_mismatch` warning were also checked against the actual BPF counters.

The input objects of the check, the instruction dumps and the test logs were not kept.
The code of the check remains in `scripts/check_mixed_rx_bytecode.go`, but its inputs from that time are not in the repository.
No performance measurement was made.

### Plan for merging into #126

#126 turns the RX body into a shared inline function with two entry points, the regular one and the options version (`xdp_rx_tcp_mixed_ext`).
If only the regular version were instrumented in the merge, invalid TCP on flows that chose Timestamps or similar options would not be counted.
The pre-load processing is applied to both entry points, in a way that also works in #125, which has no options version.
The C unmatched count is moved into the shared body, keeping the processing order of the option state and payload.
The #126 object from before the merge is also saved, and the normal paths of the regular and options versions are each compared.

On the final code of #125, `make test` (sudo race), `make examples` (13 scenarios, no failures or skips), `make test-runnable` and `make lint` passed.
The mixed and tunnel E2E tests checked `rx_tuple_mismatch == 0` and `rx_invalid_tcp == 0`.
OCR ran with 2 principal and 2 quality reviewers, and a misclassification of inputs with both an invalid length and a tuple mismatch was fixed.
An independent BPF_PROG_RUN reproduction after the fix also confirmed the change from `tuple_mismatch` to `parse_failed` and that PASS was kept.
Tests for the exit log and for rejecting structural changes in the dispatcher were added as well, and no review findings are open.

In #126, the existing DROP for a malformed Timestamp option is counted in `invalid_tcp` too.
This failure branch is also instrumented at load time, and no instructions are added to normal option handling.

In the options version of #126, even the C call on the unmatched path alone changed register allocation on the normal path.
The regular version keeps its C call, and in the options version the existing unmatched branch is redirected to a diagnostic block at load time.
After the diagnostics it returns to the original unmatched handling, so the ARP/ND PASS and the outer UDP tail call are kept.
The diagnostics reuse only the three functions they need from the regular version's spec, and the original parser uses the functions in the options version.

### Testing the diagnostics merged into #126

Compared with `76bba2b` from before the merge, in both endiannesses, the normal paths of the options version matched, in addition to regular RX and the dispatcher.
The normal RX of the options version matched for 23,246 instructions (10 functions) in little endian and 23,220 instructions (10 functions) in big endian, and the options version of TX matched byte for byte.
The classification test ran 36 cases for the regular version and 38 cases for the options version, each directly through RX and through the dispatcher.
The 2 extra cases are an invalid Timestamp option length and a duplicate Timestamp option, and they were confirmed to be classified as `invalid_tcp`.
6 cases that reject structural changes to the options version's branch, ctx argument, tail call, neighbor check and diagnostic functions also passed under sudo race.

The merge diff also got OCR by 2 principal and 2 quality reviewers.
The missing explanation of the Timestamp diagnostic reason was added to both documents, and tests for rejecting structural changes were added.
All reviewers also checked the later MPLS classification fix on both branches, and no findings are open.
The test material from that time, including the pre-merge objects, was not kept.

Following an additional Copilot finding, the classifier was fixed to skip MPLS labels at the innermost layer and classify regular UDP/ICMP as `other`.
It reuses the existing bounded MPLS parser, and UDP/ICMP over MPLS and GRE/MPLS, as well as ND inside MPLS, were added to the regression tests.
The 36-frame classification test with the additions and the normal instruction sequence check passed, and the additional OCR by 4 reviewers left no open findings.

In the full sudo race run of #126 on this host, `pkg/coreelf` hit the default 10-minute limit twice; the limit was raised to 20 minutes temporarily to confirm that the run completes.
The test helpers for regular packets and standalone TCP loaded, through `ReadCollection`, even the mixed programs they did not need every time, repeating the verifier work each time.
The regular tests were switched to `ReadBaseCollectionWithSizes`, the same as production, and each test owns its own maps.
The mixed tests in `pkg/xdperf` share loads keyed by the whole `MixedProgramFeatures`, with a mutex held from borrowing to cleanup.
At the start of each borrow, every entry of every data map is reset to zero for all possible CPUs, and LRU_HASH maps are emptied.
The tail call program arrays set at load time are kept, and the shared objects are closed in `TestMain`.
The `pkg/plugin` tests do not have the same duplicated BPF loads.
The dedicated tests that load constant combinations and mixed specializations remain, and comparing the test lists and running with `-shuffle=on` confirm what is tested and that test order does not matter.
With this, `TEST_TIMEOUT` and the CI `-timeout 20m` are removed, returning to Go's default of 10 minutes.
Per-package times before and after the change are compared using the mean of local paired differences with a 95% CI from Student's t distribution, and the times measured in CI.

When the diagnostics were merged, all 14 examples, lint and the initialization check also passed, and the final binary after the MPLS fix was rechecked with mixed, payload (6 conditions each for IPv4/IPv6) and all 22 tunnels.
`tuple_mismatch` and `invalid_tcp` in normal operation were all 0.
The temporary time limit change got OCR by 4 reviewers.

# Mixing packets and TCP flows

A Wasm plugin loaded with `--plugin` can return packets and TCP flows as one `PacketVariantSet`.
To send only TCP, you can use `tcpflow.go` (the standalone `--tcp` has been removed).
For TCP sending and `--tcp-server`, see the [TCP stream guide](tcp_stream.md).

## Running the sample

```bash
make build
# start a TCP sink on the peer; adjust the IPs and MACs below to your environment
out/bin/xdperf-sink -listen 192.0.2.2:5201

# sender
sudo out/bin/xdperf run --device eth0 --plugin mixed.go --plugin-path out/bin \
  --cfg '{"src_ip":"192.0.2.1","dst_ip":"192.0.2.2","dst_mac":"02:00:00:00:00:02"}' \
  --count 100000 --pps 2000 --tcp-flow-report flows.csv
```

[mixed.go](../../plugins/mixed.go/README.md) generates DNS-style UDP queries and 4 TCP flows.
To measure UDP replies as well, add `--recv` and run a UDP echo server on the peer.
TCP replies are handled with or without `--recv`.
You can also try it with the [mixed E2E example](../../examples/mixed/README.md), which sets up the netns and the peer.

## Writing the SDK response

The following is an example of the JSON that `plugin_process` returns.
It is not the same as the settings passed to `--cfg` on the CLI.
The packet side uses a fixed 64-byte UDP frame, and the TCP side uses 54 bytes, up to the end of the fixed header.
The addresses and MACs are examples.

```json
{
  "template_type": "variable",
  "variable_packet_template": {
    "pattern": "mixed",
    "variants": [
      {
        "kind": "packet",
        "weight": 3,
        "base_packet": {
          "data": "AgAAAAACAgAAAAABCABFAAAyAABAAEARtrfAAAIBwAACAs8IFOkAHgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
          "length": 64
        },
        "variable_params": []
      },
      {
        "kind": "tcp_flow",
        "weight": 1,
        "base_packet": {
          "data": "AgAAAAACAgAAAAABCABFAAAoAABAAD8GAADAAAIBwAACAicQFFEAAAAAAAAAAFAA//8AAAAA",
          "length": 54
        },
        "tcp_flow": {
          "flows": [{"bytes": "65536"}, {"bytes": "262144"}]
        }
      }
    ]
  }
}
```

With `kind` omitted or set to `packet`, the variant uses the existing packet generation.
It uses `base_packet`, `variable_params` and `checksums`, and precomputes a Diff for each packet.
`kind: "tcp_flow"` uses the TCP state machine, and each element of `tcp_flow.flows` is one connection.
A set that contains TCP must use `pattern: "mixed"`.
packet variants are optional, and a set of tcp_flow variants alone also works.
A set has at most 16 variants in total.
JSON that contains TCP rejects unknown fields and duplicate keys, and the whole response is limited to 32 MiB.
Packet-only and raw responses still work as before.

`weight` is a positive integer, and the total must fit in a uint32.
The weights allocate the TX iterations of a worker. When TCP cannot send because it is waiting for an ACK or has finished, that opportunity is not handed over to packet.
So 3:1 does not necessarily make TCP 25% of the frames actually sent.
It is not a ratio of bytes or connections either.
The packet side uses a finite weighted Diff pool, so rounding also occurs.

`flows[].bytes` is a uint64 decimal string.
Write it as `"65536"`. Suffixes such as the CLI's `1g` are not accepted.
`"0"` makes an unlimited flow, which needs `--count`, `--duration` or `--infinite`.
Source ports are assigned in TCP variant order, starting at `tcp_port_base` (default 10000).
With `port_first` as the first port of a one-dimensional group, the source port of index i in the group is `port_first + i`.
In a two-dimensional group, K source IPs share P ports, and each pair of source IP and port is unique.
For the next group, `flow_first` advances by K×P, and `port_first` and the offset used to compute the outer UDP ports advance by P.
Groups never share ports with each other, and the port range must stay at or below 65535.

## Varying several packet parameters with sequential

If the `VariableParams` (`variable_params`) of one packet variant contain several entries with `pattern_type: "sequential"`, every value advances by 1 at the same time each time a Diff is generated (zip style).
Each value starts at `byte_range.start`, and once `byte_range.end` has been used, it wraps back to the start on its own.
The period of the generated sequence is the least common multiple of the number of values in each range (`end - start + 1`). The Cartesian product is not enumerated.
This setting is separate from the variant selection `pattern` (`sequential` / `mixed`).

For example, with a VNI of 1 to 2 and an inner port of 1000 to 1001, the pairs are `(1, 1000) → (2, 1001) → (1, 1000) → …`, and the period is 2.
Of the 4 pairs in the Cartesian product, `(1, 1001)` and `(2, 1000)` are never generated.
If you need the Cartesian product, the plugin can split the variants by one value, fix that value in each variant, and make only the other value sequential (up to 16 variants for the whole set).

## Giving the TCP template and extra fields

| Field | Usage and constraints |
| --- | --- |
| `base_packet` | Placed directly under the variant. The bytes from Ethernet to the end of the inner TCP fixed header. `data` is base64, and `length` must match the actual number of bytes. Do not include TCP options or payload |
| `tcp_flow.destination` | IP literal and port. Required when there is no base_packet; Go then builds the template from the route and the neighbor information. It can be omitted when there is a template, and when both are given, it must match the inner destination. Each group can have a different destination |
| `tcp_flow.syn_options` / `data_options` | Fixed TCP options in base64. The engine adds MSS and WS to the SYN. Dynamic options and forbidden kinds are rejected, and the total must be 40 bytes or less |
| `tcp_flow.encapsulation` | The inner L3/L4 offsets of the tunnel, and the patch table for the outer lengths and IPv4/UDP checksums. Requires an explicit base_packet |
| `tcp_flow.timestamps` | `true` offers Timestamps in the SYN. After that they are sent only to a peer that agreed, and the engine manages TSval, TSecr and PAWS. RTO is not estimated dynamically |
| `tcp_flow.payload_pattern` | A base64 string of up to 256 bytes. It repeats aligned to the 64-bit stream position, so a retransmission produces the same content for the same position. Omitted or all zeros uses the zero-payload path |
| `tcp_flow.flows[].response_bytes` / `rounds` | Request/response exchanges. `response_bytes` is a decimal string greater than 0, and when it is set, `bytes` is the number of bytes per request. `rounds` defaults to 1, and 0 repeats until `--duration`, `--count` or `--infinite`. `bytes: "0"` is a download with no request, and the only allowed `rounds` is 1 |
| `tcp_flow.close` / `response_until_fin` / `response_timeout_ms` | Settings for variants with exchanges. `close` is `client` (default) or `server`. `response_until_fin` treats everything up to the peer's FIN as one response and cannot be combined with `response_bytes` or `rounds`. `response_timeout_ms` defaults to 10000. Not allowed on variants without exchanges. For details, see [tcp_stream.md](tcp_stream.md#request-and-response-exchanges) |
| `tcp_flow.connections` / `cps` / `port_reuse_delay_ms` | Per variant: the number of repeated connections (0 continues until the end), the target CPS (0 for a closed loop), and the quarantine time for port reuse (ms; 0 means 60000, and an explicit value must be 1000 or more). Can be combined with packet variants, several TCP variants and `--count` |
| `variable_params` | Placed directly under the variant, not under tcp_flow. Requires an explicit base_packet. Varies a byte subrange of the inner source IP. With `connections: 0`, or when the assigned ports are exceeded, expands into two-dimensional reuse of several source IPs (up to 256 IPs per group) × ports (up to 2,097,152 flows in total) |
| `checksums` | Not allowed in TCP variants. The engine generates the TCP and IP checksums |

The engine updates the TCP seq, ack, flags, window, data offset, source port, lengths and checksums.
It keeps the MAC, IP, DSCP, TTL, IPv6 flow label and similar fields of the template, but sets ECN to 0.
To fix the source IP, MAC or VLAN, put them in the template.
A group with only a destination resolves them from the route, and a tag is added automatically (PCP 0) when the route goes through an 802.1Q VLAN child.
802.1ad and similar protocols must be given in `base_packet`. Automatic generation rejects them.
The limits for fixed options are normally 32 bytes for SYN and 40 bytes for data, and 20 and 28 bytes when Timestamps are on.
These are the lengths available to fixed options that the user gives.
The whole TCP option area, including the 12 bytes of Timestamps that the engine adds and the 8 bytes of MSS/WS in the SYN, must fit in 40 bytes.
The MSS accounts for the extra headers and the data options. The effective payload must be at least 64 bytes, and the frame must stay within the MTU and the maximum frame length.

For example, when the inner IPv4 header directly follows Ethernet, the extra settings that vary the source address per flow look like this.
`AQID` is a 3-byte pattern.

```json
{
  "variable_params": [
    {"byte_start": 26, "byte_size": 4,
     "byte_range": {"start": 3221225995, "end": 3221225998},
     "pattern_type": "sequential"}
  ],
  "tcp_flow": {
    "timestamps": true,
    "payload_pattern": "AQID",
    "flows": [{"bytes": "4097"}, {"bytes": "65539"}]
  }
}
```

`byte_start` is the absolute position from the start of the Ethernet frame.
`byte_size` is 1, 2, 4, 6 or 8, and the values are in network byte order.
`sequential` increments the value in flow order and wraps at the end of the range. `mixed` draws a value for each flow at startup.
The value does not change from segment to segment.
Overlapping ranges, changes to anything other than the source IP, and addresses that end up unspecified or multicast are rejected.
Per-flow source IPs are deduplicated and stored in `tcp_src_ip_map`, separately from the per-group templates (up to 16).
Set up the addresses and routes on the device side so that replies to the changed source IPs come back and ARP/ND for them can be answered.

## Supported tunnels and limits

| Format | Supported range |
| --- | --- |
| Ethernet / VLAN | Untagged, 802.1Q, QinQ. Up to 2 VLAN levels per Ethernet header |
| VXLAN / GENEVE | UDP destination 4789 / 6081. Variable GENEVE options are parsed, but critical options are not supported |
| GRE | Version 0, with or without a key, gretap. Checksum, routing and sequence are not supported |
| IPIP | IPv4/IPv6 combinations. Generic IPv6 Destination Options are not supported |
| SRv6 | An SRH of Routing Type 4 that wraps an inner IP packet or Ethernet frame. An SRH on the IPv6 header of the TCP packet itself is not supported |
| GTP-U | GTPv1-U G-PDU. RX accepts up to 8 extension headers and S/PN. TX rejects S/PN |
| MPLS | Up to 8 labels, with IPv4/IPv6 right after the bottom of stack. Directly wrapping Ethernet is not supported |

A TX template can be up to 256 bytes, counting everything up to the inner TCP fixed header, and on RX the TCP header can start at offset 236 at most.
There can be up to 4 outer IP layers, and the patch table holds up to 8 lengths, 4 outer IPv4 checksums and 4 outer UDP checksums.
IPv4 options, IP fragments, and IPv6 extension headers other than those in the table above are not accepted.
On top of each of these limits, an overall length limit applies.

`encapsulation.lengths` lists the positions where `constant + inner TCP segment length` is written.
`kind` is `ipv4`, `ipv6`, `udp` or `gtpu`, listed in parse order from outer to inner.
`ipv4_checksums` points to the start of the outer IPv4 header, and `udp_checksums[].offset` to the start of the outer UDP header.
For outer UDP, `mode: "zero"` is allowed only with IPv4. IPv6 requires `"lco"`.
With `udp_source_port`, the outer UDP source port is `base + ((inner TCP source port - tcp_port_base) % count)`.
In a two-dimensional group, the K flows that share a port also share the outer UDP source port.
A missing patch table entry or a mismatch with the structure is an error.
For concrete patch tables, see the [template design](design_tcp_flow_template.md#stage-2-patch-table).

RX matches on the inner IP addresses and TCP ports. The outer IP, MAC, VNI, GRE key, TEID and MPLS labels are not part of the match.
It also accepts replies that come back through a tunnel different from the one used to send, and replies with the encapsulation removed.
ACK/RST are rebuilt from the TX template, not by swapping the received outer headers.
ARP/ND inside tunnels go to the host.
On the receiving side, [`--tcp-server --tcp-tunnel`](tcp_stream.md) matches the inner destination IP and port inside one level of a supported symmetric tunnel against `--tcp-listen`, and replies with the received encapsulation.
For examples with a Linux peer, see [tcp-vxlan](../../examples/tcp-vxlan/README.md) and [tcp-tunnels](../../examples/tcp-tunnels/README.md).

## End conditions and startup time

Without `--infinite`, an explicit `--count N` caps the total frames, packet and TCP, that the TX workers send.
This includes SYN, data, FIN, retransmissions, probes and RST, and excludes idle iterations, build failures and the ACK/RST that the RX side sends back on the spot.
If all TCP flows finish first, the run ends below N.
When the cap is reached, XDPerf normally does not drain; it waits 2×RTO and exits.
A signal during the wait starts a drain, which closes the open connections with FIN. A second signal during the drain sends RST.
If unfinished flows remain at exit, XDPerf logs `count reached before N flows completed` at Warn level.
If the unfinished-flow warning is the only problem, the exit code is 0. The exit code is nonzero if a flow fails, if a response is short or a connection is closed before the last exchange, or if records are lost (`tcp.ringbuf_drops`) while `--tcp-flow-report` writes during the run.
When the run ends on a time limit or a signal, XDPerf stops sending packets and drains TCP, as before.
The closing frames sent during this drain / abort do not count toward the `--count` limit.
The largest `--count` in mixed mode is 9223372036854775807.
Each CPU borrows small pieces of a shared budget. In a TCP-only set, a worker whose flows have all closed returns what it has left.
When `--count` caps repeated connections in a TCP-only set and the shared budget runs out, a worker that has nothing to send in that round also returns the rest of what it borrowed.
The other workers can then send up to the cap without waiting for the port quarantine (`port_reuse_delay_ms`) to pass.
If there are fewer flows than workers, XDPerf logs a Warn, and workers with no flows do not borrow from the budget.

In a TCP-only set where every byte count is finite, you can omit both `--count` and `--duration`.
With TCP only, XDPerf does not initialize the base packets and Diffs for packet variants, and gives every send opportunity to TCP.
With TCP only, `--duration` does not need `--pps`.
For a timed run of a set that contains packet variants, leave out `--count` and give `--duration` and `--pps`.
A set that contains packet variants initializes the Diff pool, so it needs `--count` or `--duration`. With `--infinite`, `--count` gives the length of the Diff pool, and XDPerf ignores `--pps` and sends until a signal arrives or all TCP flows finish. When `cps` is set, `--pps` is rejected.
A TCP-only set has no Diff pool, so `--count` cannot be given with `--infinite`.
In mixed mode, `--pps` caps the TX iterations, not the frames actually sent.
If you give `--count`, it must be at least the number of workers.

The Diff pool length is `min(count, 131072 × number of workers)` as before, and the whole sequence is split into one contiguous block per worker.
When the same N items of a sequence are generated, sending a pool of length N once and cycling through a sequence of period L until N items are sent give different sequences per CPU, even when the multisets of the aggregated values are the same.
With sequential selection over several variants, the block of CPU0 can fall entirely within the range of variant 0, so that CPU0 sends only variant 0.
In mixed mode TCP consumes the same budget, so how far the packet sequence gets depends on the allocation between packets and TCP.

`--rx-device` and `--swap-resp` cannot be used in mixed mode.
The destinations, connection counts, byte counts and TCP settings come from the plugin.
A 0 for `window_segs`, `mss` or `rto_ms` selects the default (32, auto, 200 ms), and an empty `ip_id` selects `flow`.
`--tcp-mss`, `--tcp-rto`, `--tcp-vlan-id`, `--tcp-vlan-pcp`, `--tcp-vlan-proto`, `--tcp-tunnel`, `--tcp-respond`, `--tcp-close-after` and `--tcp-respond-file` are for `--tcp-server` only. The same restriction applies when they are given as environment variables.
Window, MSS, RTO and IPv4 ID are set per TCP group, and the first source port is set with `tcp_port_base` of the set.

At startup, XDPerf loads the base BPF, validates the plugin response, and then loads the four mixed-only programs.
From the TX templates it sets the limit on outer header fixes and whether LCO is used, and it selects the extended TX/RX entry points if Timestamps or a nonzero pattern is present.
The tunnels that RX accepts are not limited by the TX format.
Even with a Wasm compilation cache, BPF verification is still required, so startup takes longer than in packet-only mode.
Past veth measurements are in the [design notes on startup time](design_mixed_startup.md) and the [stage 4 measurements](design_tcp_flow_template.md#stage-4-measurements). They do not guarantee the time startup takes in your environment today.

For the per-flow CSV, see [--tcp-flow-report](tcp_stream.md#per-flow-records---tcp-flow-report). For the RX classification, see [Mixed RX diagnostics](tcp_stream.md#rx-diagnostics-in-mixed-mode).
`rx_parse_failed` and the other counters include unrelated traffic and unsupported formats. They are not loss counters.

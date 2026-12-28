# TCP stream transmission (`tcpflow.go`)

The `tcpflow.go` plugin opens TCP connections from XDP and sends data over them.
By default it sends in one direction. With `response_bytes`, each connection sends a request and waits for the peer's response, which makes it a request/response exchange.
SYN, data, retransmissions and FIN go from `xdp_tx_mixed` to the TCP template path, and `xdp_rx_mixed` on the same device handles the replies.
The sending side does not use kernel TCP sockets.
The standalone `--tcp` flag and the client-side `--tcp-*` flags have been removed.
For the design, see [design_xdp_tcp.md](design_xdp_tcp.md). For the plugin settings, see [tcpflow.go](../../plugins/tcpflow.go/README.md).

## Usage

```bash
# receiver
xdperf-sink -listen 10.0.0.2:5201

# send 64 connections × 1 GB on 4 CPUs
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 4 --tcp-flow-report flows.csv \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":64,"bytes":"1000000000"}'

# IPv6; a time limit closes the unlimited flows (no PPS needed)
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin --duration 30s \
  --cfg '{"dst_ip":"fd00::2","tcp_port":5201,"flows":16,"bytes":"0"}'
```

The source IP and the destination MAC come from the route and the neighbor table.
If the route goes through an 802.1Q VLAN child of `--device`, XDPerf adds the VLAN ID automatically and sets PCP to 0.
For other VLAN protocols such as 802.1ad, XDPerf refuses to build the template from the destination alone, so give the header in `base_packet`.
To fix the addresses, MACs or VLAN details yourself, use a plugin that returns `base_packet`, such as `tcp_base` in `mixed.go`.
Give `bytes` as a decimal string. The k/m/g suffixes are not accepted.

### Settings and run limits

| tcpflow.go setting | Default | Meaning |
|---|---|---|
| `window_segs` | 32 | Upper limit on in-flight segments per flow (1..65535) |
| `mss` | auto | An MSS that fits the MTU and the header lengths. An explicit value must be 64..65535 |
| `rto_ms` | 200 | Retransmission timeout (ms) |
| `ip_id` | `flow` | Increment the IPv4 ID per connection. `shared` increments it per TX CPU |
| `port_base` | 10000 | First source port of the whole set. This value plus the number of ports assigned must be at most 65536 |

A numeric 0 selects the default, and an empty string for `ip_id` selects `flow`.
If every flow is finite, you can omit `--count` and `--duration`.
If any flow has `bytes: "0"`, you need `--count`, `--duration` or `--infinite`, except for downloads with `response_bytes`.
`--count` caps the total frames sent by the TX workers, including SYN, retransmissions and FIN.
If all TCP flows finish first, the run ends below the count.
When the cap is reached, XDPerf waits 2×RTO and prints a warning if unfinished flows remain.
A signal during this wait starts a drain that closes the connections with FIN, and a second signal during the drain sends RST on the open connections.
If the unfinished-flow warning is the only problem, the exit code is 0.
The exit code is nonzero if a flow fails, if a connection is closed in the middle of a response or before the last exchange, or if records are lost (`tcp.ringbuf_drops`) while `--tcp-flow-report` writes its output during the run.
With `--duration` and signals, the drain closes the connections, and the frames of this shutdown do not count toward the count.
`--infinite` ignores `--pps` and sends at full speed (when `cps` is set, `--pps` cannot be used with it). It runs until SIGINT/SIGTERM arrives or all TCP flows finish, then drains the connections. With a TCP-only set, `--count` cannot be given.
`--pps` caps the TX iterations, idle ones included, and a TCP-only duration run does not need it.
`--rx-device` and `--swap-resp` cannot be used with TCP flows.
`--tcp-mss`, `--tcp-rto`, `--tcp-vlan-id`, `--tcp-vlan-pcp`, `--tcp-vlan-proto`, `--tcp-tunnel`, `--tcp-respond`, `--tcp-close-after` and `--tcp-respond-file` belong to the responder. Without `--tcp-server`, XDPerf rejects them when they are given explicitly, and the same applies to their environment variables.

### Output

Every second, XDPerf prints a line like this:

```
tcp: est 64 done 0 fail 0 | 9.413 Gbps acked, 812,501 segs/s, 406,114 acks/s, rtx 0/s, stalls 0/s
```

- `est` / `done` / `fail`: flows that are established / closed normally (the peer's FIN was ACKed) / failed (RST received, or the SYN/FIN retransmission limit reached)
- `Gbps acked`: goodput computed from the bytes the peer ACKed in the last second (TCP payload only)
- `rtx`: retransmitted segments; `stalls`: times the next data of a scanned flow candidate did not fit within the window limit

At exit, XDPerf logs the cumulative values as `tcp final statistics`: syn_sent, established, done, failed, data_segments,
bytes_acked, retransmits (split into timeout and dupack), acks_rcvd, acks_sent, window_stalls and others.

`window_stalls` counts observations per scanned candidate, not lost send opportunities. One send opportunity scans up to 8 candidates, and a later candidate can still send when one in the middle is at its window limit.
For a run that ends when all flows finish, the share of opportunities that sent nothing is `1 - tcp_tx / tcp_opportunities` in `mixed final statistics`. For a run that ends on the duration or a signal, sends during the drain also go into `tcp_tx` while their opportunities are counted separately in `drain_opportunities`, so this formula does not apply.

### Per-flow records (`--tcp-flow-report`)

With `--tcp-flow-report flows.csv`, XDPerf writes one CSV row per flow, failed connections included.
When ports are reused, XDPerf opens the file once it is ready to send, writes the records of reused entries during the run, and collects the rest at exit.
When ports are not reused, it writes all records at exit.

```
flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked
0,20000,done,102,100,0,104,2,144800
```

- `tx_pkts`: frames sent by the TX program, including SYN, data, FIN, retransmissions, probes and RST
- `tx_data`: new data segments (first transmissions); `tx_rtx`: retransmitted data segments
- `rx_pkts`: frames received from the peer; `rx_replies`: ACKs and RSTs sent back by the RX program
- `bytes_acked`: payload bytes the peer ACKed

The frames a flow sent are `tx_pkts + rx_replies`. A frame is counted after it is built, so frames that failed to build are not included; they are counted in `build_errors`. The count is taken when the frame is handed to XDP_TX, so later losses in the driver or on the path are not included.

You can use these records as a reference when checking the counts of programs that observe traffic on the path, such as the Datapath Plugin. In a run on kind with 16,384 flows and 0.5% injected loss, which caused 8,387 retransmissions, the per-flow counters at the Pod egress (cil_from_container) matched `tx_pkts + rx_replies` from this record, both in total and in distribution.

## How it works

- Sending uses the existing live frames loop as a pacer. Each iteration looks at up to 8 flows in the worker's group, picks one that can send,
  builds a SYN, data segment, FIN or retransmission, and returns XDP_TX. If there is nothing to send, it returns XDP_DROP and no frame goes out.
- The RX program handles only packets of the test flows, where the destination IP, the source port range and the peer's port all match,
  and sends ACKs back with XDP_TX when needed. Everything else gets XDP_PASS, so other traffic on the same NIC is not affected.
  Packets of the test flows are never passed to the kernel, because there is no socket and the kernel would answer with RST.
- The window is fixed. Three duplicate ACKs retransmit only the first segment, and an RTO triggers go-back-N. There is no SACK and no congestion control. Plugins that support it can turn on Timestamps.
- The payload is all zeros. The checksum depends only on the pseudo-header and the TCP header, so building a segment is O(1).
- After the last flow closes, the RX program stays for `2 * rto` and ACKs any FIN the peer retransmits.
- If the MSS the peer gave in its SYN-ACK is smaller than ours, that flow uses the peer's value. This is for tunnel paths.
- Shutdown: `--duration` or the first SIGINT starts a drain, which stops new data and sends FIN. If the drain does not finish within `127 * rto + 1s`, or a second SIGINT arrives, XDPerf sends RST on the open flows and exits. If the peer still holds a connection left by the previous run, XDPerf answers the stale ACK that comes back to the next run's SYN with RST and opens the connection again.

## XDP responder (`xdperf run --tcp-server`)

In this mode the receiving side also answers from XDP alone, without kernel TCP. It is the TCP counterpart of the UDP `--recv --swap-resp` echo:
it answers SYN with SYN-ACK, data with ACK (the received data is discarded), and FIN with FIN+ACK.
The peer can be a one-way `tcpflow.go` client,
or an ordinary Linux TCP client that sends in one direction and closes, such as socat or nc.
With `--tcp-respond Q:R`, the responder returns a fixed single-segment response of `R` bytes (`1 <= R <= min(effective_mss - 12, 2048)`) for every `Q` bytes of request,
so it can also be the peer of `tcpflow.go` with single-segment responses (`response_bytes` / `rounds`), and of `curl --http1.0` when combined with `--tcp-close-after 1 --tcp-respond-file <path>`.
When the peer is a kernel TCP client such as `curl` or `socat` on veth, or with generic XDP, keep `R` at or below the payload length of the last segment of the request (`R <= Q` for a one-segment request), because of the tailroom limit of the receive buffer. See [Limitations and notes](#limitations-and-notes) below.
For multi-segment responses with `R > effective_mss - 12` (or `R > 2048`), or for an iperf3 peer that holds a control connection, use `xdperf-sink -respond`.

```bash
# receiver without tunnels: listen on 10.0.0.2:5201 (10.0.0.2 must be on eth0; the kernel answers ARP/NDP)
sudo xdperf run --tcp-server --device eth0 --tcp-listen 10.0.0.2:5201

# listen on all IPv6 addresses / with a VLAN tag / ACK every 2 segments
sudo xdperf run --tcp-server --device eth0 --tcp-listen '[::]:5201'
sudo xdperf run --tcp-server --device eth0 --tcp-listen 10.0.100.2:5201 --tcp-vlan-id 100
sudo xdperf run --tcp-server --device eth0 --tcp-listen :5201 --tcp-ack-every 2
```

| Flag | Default | Meaning |
|---|---|---|
| `--tcp-server` | | Enable the XDP responder (implies `--recv`). Cannot be used with `--swap-resp` or `--rx-device` |
| `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]` | `:5201` | Where to listen. For TCP inside a tunnel, give the inner destination IP and port. Several ports can be given with commas and `lo-hi` ranges, for example `:80,443,5201-5216`. Without an IP it means all IPv4 addresses, and `[::]:...` means all IPv6 addresses |
| `--tcp-max-conns` | 262144 | Size of the flow table (LRU) |
| `--tcp-ack-every` | 1 | Send an ACK every N in-order data segments. Segments with PSH or FIN, duplicates and out-of-order segments are always ACKed at once |
| `--tcp-mss` | 1448 / 1428 (-4 with VLAN), capped by the MTU | MSS advertised in the SYN-ACK |
| `--tcp-sweep-after` | `max(65 * --tcp-rto, 2s)` | Remove entries stuck in `LAST_ACK` / `FIN_WAIT` / `SYN_RCVD` and waiting `TIME_WAIT` entries this long after their last packet (see below). It must be longer than the peer's FIN / SYN retransmission interval (up to `rto << 6`); otherwise the responder deletes live flows and answers them with RST |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 | Outer VLAN ID, and the PCP used when the tag is restored |
| `--tcp-vlan-proto` | `802.1q` | TPID of the outer tag to restore: `802.1q` or `802.1ad`, case-insensitive. The environment variable is `XDPERF_TCP_VLAN_PROTO` |
| `--tcp-tunnel` | off | Answer TCP inside symmetric encapsulation (QinQ, VXLAN, GENEVE, GTP-U, GRE v0 with an optional symmetric key, IPIP/SIT, single-label MPLS) by turning the packet around in XDP. Unsupported formats (SRv6, GRE with C/R/S bits, GTP-U extension headers, multi-label MPLS) get `XDP_PASS` |
| `--tcp-respond Q:R` | off | Fixed single-segment response mode. Returns `R` bytes for every `Q` bytes of request (`1 <= R <= min(effective_mss - 12, 2048)`, which reserves 12 B for RFC 7323 Timestamps; `k`/`m`/`g` and `K`/`M`/`G` suffixes are accepted). Requests are handled one at a time. For multi-segment responses, use `xdperf-sink -respond` |
| `--tcp-close-after N` | 0 | Piggyback `FIN` on the N-th response sent (`0..4294967295`) so that the server closes the connection. `0` keeps it open until the peer closes. Requires `--tcp-respond` |
| `--tcp-respond-file PATH` | off | A regular file of exactly `R` bytes sent as the response body. XDPerf uses `os.Stat` to check that it is a regular file of the right size before reading it. Without it the body is all zeros. Requires `--tcp-respond` |
| `--duration` | | Stop after the given time. Without it, run until SIGINT / SIGTERM |

The per-second line, and `tcp server final statistics` at exit, where `accepted` / `closed` / `bytes` mean the same as in the `xdperf-sink` JSON:

```
tcp-server: active 64 accepted 64 closed 0 | 9.401 Gbps rcvd, 811,922 segs/s, 811,922 acks/s, ooo 0/s, rst 0/s
```

How it works:

- Packets not sent to a listening port get XDP_PASS, so other traffic on the same NIC and ARP / NDP are not affected. TCP in a supported format whose destination IP and port match the listen condition is handled inside XDP. With unsupported encapsulation, packets go to the kernel even when the inner destination is a listening port. At startup XDPerf checks the TCP state in `/proc` for the target addresses. When listening on all addresses, these are the addresses of `--device` and of stacked links such as bridge / bond / team masters, VLAN, macvlan and ipvlan. If `--tcp-listen` covers an active connection on those addresses (`ESTABLISHED` / `SYN_SENT` / `SYN_RECV` / `CLOSE_WAIT`, or a closing socket still owned by a process), XDPerf refuses to start so that it does not cut existing traffic such as SSH. To get around this, use the list syntax to leave out those ports or the ephemeral port range. XDPerf also warns at startup when the listen set overlaps closing sockets with no owning process (`FIN_WAIT*` / `CLOSING` / `LAST_ACK`), host `LISTEN` sockets, or the ephemeral port range (`ip_local_port_range`). The stacked-link scan does not see addresses under Open vSwitch bridges (devices attached to `ovs-system`). With `--tcp-tunnel`, it also does not check the inner addresses of VXLAN and GENEVE tunnels, or of GRE/IPIP tunnels with no lower device set.
- The responder has no timers, so it retransmits a SYN-ACK or FIN+ACK only by answering when the peer retransmits its SYN or FIN. Linux clients do retransmit, so this is not a problem in practice.
- A flow left in `LAST_ACK` or `FIN_WAIT` because the peer's final ACK or FIN never came is counted as closed and deleted by the sweeper on the Go side after `--tcp-sweep-after` (`closed_implicit`). A `SYN_RCVD` entry that never completes is deleted as `syn_timeouts`. A `TIME_WAIT` entry is deleted without being counted, because it was already counted in `closed` when it entered that state. At exit, all remaining entries are collected regardless of their age.
- With `--tcp-respond Q:R`, the responder accumulates in-order request bytes in `ESTABLISHED`. Each time it reaches the next `Q`-byte boundary, it sends one single-segment response (`PSH|ACK`) of `R` bytes, which are the contents of `--tcp-respond-file` or all zeros without it. Requests are handled one at a time. While a response is unacknowledged (`resp_in_flight > 0`), the responder does not accept bytes of the next request. When the response fits the peer's MSS and the MTU and one segment crosses the `Q` boundary (`req_bytes + n > Q`, including coalesced retransmissions by Linux `tcp_retrans_collapse` and several requests sent together), the responder accepts only the `Q - req_bytes` bytes up to the next `Q` boundary and returns the response with `ack = boundary`. It leaves the remaining bytes, and a trailing `FIN`, unaccepted, and accepts them one request at a time as the peer retransmits. Set `Q` to the size of one request. If `Q` is smaller than one request segment, the bytes past the `Q` boundary in a segment are accepted after the peer retransmits them. The responder processes the `ack` of an incoming segment first. If that acknowledges the outstanding response, it accepts data up to the next `Q` boundary. If a segment that carries new data, including one with `FIN`, arrives while the response is still unacknowledged, it does not advance `rcv_nxt`, `bytes_rcvd` or `req_bytes`. Instead it retransmits the outstanding response with `ack = rcv_nxt` (`+FIN` if it already piggybacked `FIN`) and counts this in `resp_retransmits`. A pipelined extra request that arrives before the previous response is acknowledged is not accepted and is handled when the peer retransmits it, so each extra single-segment request costs about one retransmission timeout (RTO) of the peer. For back-to-back multi-segment sends that enter fast retransmit after three or more duplicate ACKs, SACK is not negotiated, so each NewReno loss recovery advances by one request `Q`. Clients that wait for each response before sending the next one are not affected: `tcpflow.go` with `response_bytes`, `xdperf-sink`-style request/response exchanges, and `curl --http1.0`. Because the responder has no timers, it does not send a bare ACK that acknowledges everything the peer sent while its own response or `FIN` is unacknowledged. If it receives an in-order `FIN` together with duplicate data while the response is unacknowledged (the tail of a coalesced retransmitted request + `FIN`), it accepts the `FIN` and returns the outstanding response + its own `FIN` (`seq = snd_una`, `ack = rcv_nxt`). For an in-order `FIN` with no data, in `ESTABLISHED` it sends its own `FIN+ACK` at the seq right after the response and moves to `LAST_ACK`, and in `FIN_WAIT` it retransmits `FIN+ACK` with an `ack` that includes the peer's `FIN`. On the abnormal paths, namely PAWS rejection, challenge ACKs (a duplicate SYN after the connection is established, or an RST with `seq != rcv_nxt`) and `ack > snd_nxt`, the same rule holds: while a response or its own `FIN` is unacknowledged, it returns the outstanding response (`+FIN`) with the same `ack = rcv_nxt`, or its own `FIN+ACK`, and returns a bare ACK only when nothing is outstanding. For out-of-order data (`seq > rcv_nxt`), it returns a pure duplicate ACK with no payload to prompt a fast retransmit. In `FIN_WAIT`, for a segment with `ack == snd_nxt - 1`, which acknowledges the response data but not its own `FIN`, retransmitting `FIN+ACK` takes priority. It ignores old pure ACKs with `ack < snd_una` (no data, no `FIN`). A pure ACK that arrives in `ESTABLISHED` with `seq >= rcv_nxt` normally does not trigger a retransmission either: it is dropped, and the flow recovers when the peer retransmits its completing segment or sends a keepalive (`seq < rcv_nxt`). There is one exception. If the scaled receive window was smaller than `R` when the response was sent, or a retransmission was suppressed because the window was smaller than `R`, the responder marks the flow. While the response is still outstanding, the first pure ACK that opens the scaled window to `R` or more makes it retransmit the response once and clear the mark. This recovers the case where the peer accepted only the `ack` of the response and dropped its payload, for example because of a zero window, and later sent a window update. While the peer advertises a window smaller than `R`, the responder does not retransmit and keeps the flow. In `FIN_WAIT` / `LAST_ACK` after it has sent its own `FIN`, it retransmits even on a pure duplicate ACK if the window is `R` or more. The responder parses the peer's MSS from the SYN. When the MSS is absent, or an MSS option with a length other than 4 is ignored, it uses IPv4=536 / IPv6=1220 as RFC 9293 specifies. If `R` plus the TCP options it sends exceeds the peer's MSS, or the frame length including the tunnel overhead exceeds the device MTU, it accepts the whole segment without cutting it at the `Q` boundary, sends no response, and counts it in `resp_too_large`. With `--tcp-tunnel`, it warns at startup about each tunnel type whose worst-case overhead + Timestamps + `R` exceeds the MTU, and gives the largest `R` that fits that type. Increments of the statistics counters take effect only after the reply frame has been built. If building fails, the responder leaves the existing flow state and every other statistics counter unchanged, `accepted` included, so no counter ever goes down. It counts only `build_errors` and drops the frame, and the same segment is retried as is when the peer retransmits it.
- `--tcp-close-after N` counts the responses actually sent, piggybacks `FIN` on the N-th one, and enters `FIN_WAIT`. In `FIN_WAIT` the responder still accepts in-order data but sends no new responses. It returns `FIN+ACK` while its own `FIN` is unacknowledged and `ACK` once it is acknowledged, and it also answers a `FIN` from the peer in a simultaneous close with `FIN+ACK`. Once both the peer's `FIN` and the `ACK` of its own `FIN` have arrived, it moves to `TIME_WAIT` (`closed++`) and answers a retransmitted `FIN` from the peer with `ACK`. `TIME_WAIT` entries stay in the table until `--tcp-sweep-after` (default `max(65 * 200ms, 2s) = 13s`, with a sweep period of 1 second). So with `--tcp-close-after`, the connection rate the responder can sustain without LRU eviction is capped at roughly `tcp-max-conns / sweep-after`. With the defaults that is `262144 / 13s ≈ 20,165 CPS`, or `262144 / (13s + 1s) ≈ 18,725 CPS` when the sweep period is counted. For a higher CPS, raise `--tcp-max-conns` or shorten `--tcp-sweep-after` so that `tcp-max-conns >= CPS * (sweep-after + 1s)`.
  `tcp server final statistics` at exit includes `responses`, `response_bytes`, `resp_retransmits`, `resp_too_large` and `resp_wnd_suppressed`.
  `resp_wnd_suppressed` is the number of times the responder skipped a retransmission because the scaled receive window was smaller than the outstanding response.
  Sending the first response into a small window does not increase it.
  With `--tcp-respond`, the per-second line and `tcp_server` in `--summary-json` also show the cumulative values of these five fields, even when they are 0.
  Without it, the line and the JSON leave these five fields out.
- When no flow matches, an RST is dropped and a SYN without ACK goes through normal connection setup. Any other segment is answered with RST, so a Linux client fails at once instead of hanging.
- `--tcp-ack-every N` collects N segments without PSH before sending an ACK. The `tcpflow.go` client sets PSH on the last segment of a flow and on the segment that fills the window, so it does not stall. If a sender that does not set PSH stops after fewer than N segments, though, no ACK goes out until the peer's RTO. Keep N at about 2 to 4.
- If the SYN carries RFC 7323 Timestamps, the responder echoes them in the SYN-ACK and in every later reply other than RST, and runs the PAWS check. An old TSval is counted in `paws_drops`, and the responder returns the outstanding response or its own `FIN` if there is one, and otherwise the current ACK. It does not return SACK. The advertised window is 65535, with WS=7 if the peer offered Window Scale. The received data is discarded, so the window is effectively unlimited.
- Flow state is kept in an LRU_HASH, and a non-blocking atomic trylock on the `busy` field of each entry prevents parallel updates of the same flow.
  If an RST arrives while another CPU is processing the same flow, the responder holds on to its sequence number, one at most.
  The CPU that releases the lock deletes the connection only if that number matches the receive position after the processing is committed or rolled back.
  RSTs that could not be held, and other contending packets, are dropped without waiting and counted in `busy_drops`.
  Data and FIN are retransmitted, but a lone ACK or RST is not.

If you swap the responder for `xdperf-sink` (kernel TCP) and put both results in one table, you can separate the limit of the path, for example Cilium's NodePort, from the limit of the backend TCP stack.

To answer TCP inside a tunnel with `--tcp-tunnel`, give the inner destination IP and port to `--tcp-listen`.
For example, if the VXLAN outer address is `10.0.0.2` and the inner one is `192.168.0.2:5201`, use `--tcp-listen 192.168.0.2:5201`.
The outer destination IP is not part of the listen condition, but it is used together with the outer source IP to identify the flow.
If the inner IP is not on the outer device, XDPerf prints a warning, but you still need to check inner address resolution yourself.
ARP and IPv6 ND inside L2 tunnels go to the kernel, so either set up a tunnel interface the kernel can answer on, or give the peer static neighbor entries.

With `--tcp-tunnel`, even an explicitly set large MSS is limited per SYN so that the advertised value fits the header length and the MTU.
If less than 64 bytes remain after the headers are subtracted, the SYN is dropped and counted in `mtu_drops`.
After Timestamps are negotiated, an ACK without TSopt is counted in `ts_missing`, and a TSopt whose length is not 10, or a duplicated TSopt, is counted in `bad_length`.
These counters appear in the final statistics and in `tcp_server` of `--summary-json`.
When `busy_drops` or `paws_drops` grows, the per-second line also shows the increments.

### Replies across a VLAN (`--tcp-vlan-id` / `--tcp-vlan-pcp` / `--tcp-vlan-proto`)

If the responder's peer is behind a VLAN, give the peer's VID, as in `--tcp-vlan-id 100`.
XDP attaches to the parent device such as `eth0`, so the responder handles the VLAN tag itself.
On veth, when the peer sends from a VLAN subinterface, the 802.1Q tag goes into the skb metadata (hwaccel) instead of the frame, and XDP sees an untagged frame.
The same happens with rx-vlan-offload on a real NIC.
The responder rewrites the received frame in place and returns it with XDP_TX, so unless it adds the tag back, the reply goes out untagged and never reaches the peer.
With VLANs on veth or in containers, this setting is required in practice.

If the tag is still in the frame, the responder returns it as is, TPID and PCP included. If the tag was stripped, it restores the tag with the given VID and `--tcp-vlan-pcp` (default 0).
The restored TPID is 802.1Q (0x8100) by default. To restore an S-tag, even for a single 802.1ad tag, give `--tcp-vlan-proto 802.1ad` (0x88a8).
The advertised MSS that XDPerf sets automatically is reduced by the 4 bytes of the tag.
With VID 0, no tag is added. Answering tagged frames requires `--tcp-tunnel`.

For example, for QinQ with S-tag 100 outside and C-tag 200 inside, run:

```bash
xdperf run --device eth0 --tcp-server --tcp-tunnel --tcp-vlan-id 100 --tcp-vlan-proto 802.1ad --tcp-listen 10.0.200.2:5201
```

If `10.0.200.2` is configured on `eth0.100.200`, a startup warning may tell you to check the inner ARP/NDP.
This is because the check of listen addresses covers only `eth0` and the VLANs directly on it, so it cannot find the address on the second level.

In this example, when XDP receives only C-tag 200, the outer S-tag 100 is added back only on veth, or on a device that had `rx-vlan-stag-hw-parse` enabled at startup.
If the outer tag is `802.1q`, devices other than veth need `rx-vlan-hw-parse` (`rx-vlan-offload` in `ethtool -k`).
In the startup log, `vlan_proto` is the protocol of the tag to restore, and `infer_qinq` and `infer_qinq_reason` show whether this inference is on and why. If XDPerf cannot read the device features, it turns the inference off.
When the inference is off, when both tags are visible, or when only the S-tag is visible, frames whose outer VID differs from the setting go to the kernel and are counted in `vlan_mismatch`.

With the inference on, a single C-tag from another VLAN cannot be told apart from QinQ whose outer tag was stripped. Nor can the responder tell the tags apart when the outer and inner VIDs are the same, so in that case keep both tags in the frame.

With `--tcp-tunnel`, the responder matches the inner TCP destination inside VXLAN (UDP 4789), GENEVE (UDP 6081, options up to 64 bytes), GTP-U (UDP 2152), GRE v0, IPIP, SIT and single-label MPLS.
It parses only one level of tunnel. VXLAN inside GRE and similar nestings go to the kernel.
The GRE key is returned unchanged, so both directions must use the same value. A different key means a different flow. For ip6gre and ip6tnl, the encap limit that Linux adds is kept as well.
GRE C/R/S bits, outer IPv4 options or fragmentation, and other outer IPv6 extension headers get `XDP_PASS`. When the packet can be identified as a tunnel, it is counted in `tunnel_unsupported`.
Both counters appear in the final statistics and in `tcp_server` of `--summary-json`.

If you can change the peer's settings, you can also run `ethtool -K <dev> txvlan off` on the sender so that the tag goes into the frame. Without `--tcp-tunnel`, you still need to give the VID on the responder.
On the sending side, in plugins such as `tcpflow.go`, the VLAN tag is added automatically when the route goes through an 802.1Q child. Otherwise, give it in `base_packet`.

## Limitations and notes

- The source IP must be on `--device` or on a VLAN subinterface. Answering ARP/NDP is left to the kernel.
- Mixed RX matches on the inner TCP addresses and ports. The outer VLAN ID is not part of the match.
- With a veth peer, skbs built from live frames carry no flow hash, so all flows land in the same GRO bucket. One bucket holds at most 8 flows (`MAX_GRO_SKBS`), so with 9 or more flows nothing is coalesced, even with `ip_id: "flow"`. On kind, 8 flows gave 8 segments/skb and 9 flows gave 1. Real NICs, where RSS sets the hash, do not have this limit.
- TCP flows do not support separation with `--rx-device`.
  For which QinQ and tunnel formats are supported, see the [mixed transmission guide](mixed_variants.md).
  Responses of `--tcp-server --tcp-respond` are limited to one segment (`1 <= R <= min(effective_mss - 12, 2048)`). For larger multi-segment responses, use `xdperf-sink -respond`.
- `--tcp-server --tcp-respond Q:R` builds the response in place by resizing, with `bpf_xdp_adjust_tail`, the frame of the received segment that completed the request. So when `R` exceeds that segment's payload length, the receive buffer needs tailroom of `R` minus the payload length of the completing segment, not `R - Q`. The RX buffers of native XDP on real NICs (2 KiB up to a page) and the live frames of `tcpflow.go` have plenty of room. With generic XDP, the tailroom depends on the driver. On veth, cloned skbs sent by kernel TCP clients such as `curl` and `socat` are copied into a buffer sized to the packet, which leaves less than 64 bytes of tailroom. When the tailroom is short, building the frame fails (`build_errors`) and no response is sent; a response gets through only when a retransmission happens to land in a larger fragment. Requests split into several segments can therefore fail even with `R <= Q`, for example `2k:1k` on veth when the last segment is 600 B. With kernel clients on veth, or with generic XDP, keep `R` at or below the payload length of the request's last segment (`R <= Q` for a one-segment request; see `linux4respsrv` in [examples/tcpstream](../../examples/tcpstream/README.md)), use native XDP on a real NIC, or use `xdperf-sink -respond`.
  On veth or generic XDP, including when `--xdp-mode auto` falls back to generic, XDPerf warns once at startup if `R` is larger than 64 bytes.
- To try this on veth, read the notes in [examples/tcpstream](../../examples/tcpstream/README.md): the peer needs an XDP program, and the small rings cause retransmissions.

## Verification (veth)

```bash
make build
sudo examples/tcpstream/setup.sh
sudo examples/tcpstream/test.sh      # IPv4 / IPv6 / VLAN; both xdperf-sink and --tcp-server as receivers; socat → --tcp-server; --tcp-respond exchanges and file responses
sudo examples/tcpstream/teardown.sh
```

## Mixing UDP and TCP

`--plugin mixed.go` returns UDP packets and TCP flows in one variant set.
For usage and settings, see the [mixed transmission guide](mixed_variants.md). For the design of the allocation, see [Design of mixed variants](design_mixed_variants.md), and for a working check, see the [E2E example](../../examples/mixed/README.md).
Mixed mode supports QinQ and various tunnels, Timestamps, repeating payloads and per-flow source IPs.
`tcpflow.go` uses all-zero payloads.
`mixed.go` accepts `payload_pattern` and `timestamps`.
In mixed transmission too, `--tcp-flow-report` writes only the TCP flows to the CSV.

### RX diagnostics in mixed mode

`mixed final statistics` shows the following cumulative values. They are packet counts summed over all CPUs and do not include replies that matched normally.
Each packet falls into exactly one of them.

| Field | Meaning |
| --- | --- |
| `rx_parse_failed` | The parser could not reach the inner TCP. Includes unsupported tunnels, the parse limit, length mismatches, IPv4 options, fragments and similar cases |
| `rx_port_outside` | The inner TCP destination port is outside the XDPerf flow range. Unrelated traffic such as SSH also lands here |
| `rx_tuple_mismatch` | The destination port is in the flow range, but the IP version, the addresses, the source port or another field does not match the template. A warning is printed at exit |
| `rx_neighbor` | Outer or inner ARP or IPv6 ND (ICMPv6 types 133–137) passed with PASS |
| `rx_other` | Traffic other than TCP, such as ordinary UDP or ICMP |
| `rx_invalid_tcp` | Dropped after matching a flow, by the format checks on the TCP header length, the IP length and the Timestamp option |

If `rx_tuple_mismatch` grows, first compare it with the flow report. Then check the peer's listening port, IPv4/IPv6, the source and destination addresses, rewriting by NAT, and other traffic that uses the same destination port.
If replies are missing, also check `rx_parse_failed` and `rx_invalid_tcp`, and look into unsupported tunnels and header formats, fragmentation caused by the MTU, and the tunnel settings of the peer.
These values alone do not prove that replies were missed or lost.
In particular, a parse failure says nothing about whether the packet was TCP or belonged to a test flow.
`rx_parse_failed`, `rx_port_outside`, `rx_tuple_mismatch` and `rx_other` classify a packet at the point where it left TCP matching, and the packet may then be handed to the existing outer UDP RX processing and dropped there.
None of these counters validate TCP checksums or ARP/ND as a whole.
ND is counted only in forms where the parser reaches ICMPv6 directly. ND behind an unsupported extension header counts as a parse failure.

With `--otlp-endpoint`, mixed mode exports `xdperf.mixed.rx` (unit `{packet}`, a cumulative monotonic counter).
The `reason` attribute is the field name without `rx_`: `parse_failed`, `port_outside`, `tuple_mismatch`, `neighbor`, `other` and `invalid_tcp`.
XDPerf registers this metric after it has validated the plugin and selected mixed mode.

## Repeated connections and achieved CPS

`connections` in `tcpflow.go` is the number of connections to attempt across the whole variant.
If it is omitted, each flow runs once as before. A positive M attempts up to M connections.
The N flows of `flows` become the concurrent slots. When a connection finishes or fails, its slot starts the next connection with the same `bytes` and template.
A failure also uses up one attempt.

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 1 --tcp-flow-report connections.csv \
  --cfg '{"dst_ip":"192.0.2.2","flows":4,"bytes":"1024","connections":1000}'
```

`connections: 0` requires `--duration`, `--count` or `--infinite`.
When the time is up or a signal arrives, XDPerf stops opening new connections and closes the ones already started with the usual drain.
When `--count` is reached, it normally waits 2×RTO and exits, with a warning if connections are unfinished or attempts remain.
A signal during the wait starts the shutdown with FIN, and another signal during that shutdown sends RST.
The `reason` in the final log (`duration elapsed` / `count reached` / `signal`) tells these early ends apart from finishing the planned number (`all flows closed`).
Mixing with packet variants, using several TCP variants, and combining with `--count` all work, and each TCP variant can set its own `connections`, `cps` and `port_reuse_delay_ms`. They cannot be combined with `bytes: "0"`.
With several TCP variants, the source port space `65536 - port_base` first reserves the flows of the non-repeating groups and splits the rest evenly among the repeating groups. A group whose finite `connections` is at most its even share reserves only that many.
This split decides which groups expand in two dimensions. A group with K source IPs and M connections gets at most M/K ports, rounded up, and the remainder is redistributed evenly to the other repeating groups.
If the overall flow limit (2,097,152) further reduces the ports of the two-dimensional groups, the freed ports go only to the one-dimensional repeating groups.
Each added port also needs one flow, so the two-dimensional split is recomputed to stay within the limit.
Other two-dimensional groups do not get the freed ports, even if they are short of ports.
Each extra port in a two-dimensional group needs one flow per source IP, so increasing its share can force another group to give up flows.
XDPerf keeps the split because no setting specifies which group should give up flows.

For example, with `port_base: 10000`, a group with 4 source IPs (`connections: 200000`) and a group with 256 source IPs (`connections: 0`) each get 27,768 of the 55,536 ports.
The flow limit cuts the second group to 7,758 ports, and the difference of 20,010 ports stays unused.
The first group has 111,072 distinct source IP and port pairs (4 × 27,768), so the remaining 88,928 attempts must reuse pairs after the quarantine set by `port_reuse_delay_ms`.

When the flow limit leaves ports unused, XDPerf warns once for each two-dimensional group where `connections` exceeds the number of distinct source IP and port pairs.
In this example, the warning for the first group reports 88,928 attempts that require reuse (`reuse_attempts`) and 20,010 unused ports (`idle_ports`).

With `connections`, finished ports can be reused after a quarantine.
`port_reuse_delay_ms` is 60000 ms when omitted or 0, and an explicit value must be at least 1000 ms.
FAILED ports are quarantined too. A valid retransmitted FIN to a DONE port gets an ACK and extends that port's quarantine.
A port in quarantine does not occupy a concurrent slot, but slots do not lend ports to each other.

In a one-dimensional layout, let `P` be the port capacity assigned to the group (at most `65536 - port_base`), `flow_first` its first index, and `N` the effective number of slots. Slot s of the group cycles through the map indices `flow_first + s, flow_first + s + N, ... < flow_first + P`.
With `port_first` as the first port of the group, the source port of the 64-bit connection number `j = s + k*N` is `port_first + s + (k mod Qs)*N`, where `Qs = 1 + floor((P-1-s)/N)` is the number of ports slot s uses.
A two-dimensional group shares P ports among K source IPs and tells flows apart by the pair of source IP and port.
After such a group, `flow_first` advances by K×P and `port_first` advances by P.
So for a later one-dimensional group, you cannot compute the first port from `port_base + flow_first`.
The memory for the state does not grow with the total number of connections.
With reuse, the effective number of slots is at most P in one dimension and K×P in two dimensions.
If a finite `connections` is within this limit, the state of every connection is kept.

The 60 seconds are a conservative default for practical use.
With a short quarantine, check the effects of state left on the peer and in CT/NAT on the path, and of delayed packets.
The quarantine state is lost when the run ends, so nothing protects reuse of the same tuple across runs.
For a rerun, use a dedicated netns, an unused port range, or a different source IP.
The number of connection slots does not limit how many TIME_WAIT entries remain on the peer or how many conntrack entries remain in an LB.

`started` is the number of connections whose first SYN was built successfully. It differs from `syn_sent`, which includes retransmissions.
The CPS in the periodic line is the change in the started, established and done counters divided by the measured elapsed seconds.
`started_cps`, `established_cps` and `done_cps` in the final log cover only the load period, and `load_seconds` and `drain_linger_seconds` are shown separately.
`--tcp-flow-report` writes one row per started connection. With settings that reuse ports (`connections: 0`, or more total attempts than the expanded port space), the entries that are reused after quarantine are written to the CSV during the run through a BPF ringbuf (`tcp_flow_rb`, 16 MiB), and the remaining entries are collected at exit. The `flow` column is `src_port - port_base` in 1D without reuse. With port reuse or 2D expansion, it is the connection number `j` for a single TCP group and `<group>:<j>` for several groups. If the ringbuf overflows and drops records, the drops are recorded in `ringbuf_drops`, and XDPerf exits nonzero after writing the CSV and the summary JSON.

`cps` sets a target for connection starts per second.
Omitted or 0 keeps the existing closed loop, which waits for connections to finish and refills them.
When sending from veth with `cps` set on every variant, the default of `--batch-size` is 8 instead of 256. For large transfers, `--batch-size 64` is faster.
A positive value requires `connections` and cannot be used with `--pps`.
The source-IP `variable_params` (`src_ip` / `src_ip_count` / `dst_mac` in `tcpflow.go`) can be used with `cps` and port reuse. With `connections: 0`, or with `connections` larger than the ports assigned to the group, the group expands into a two-dimensional space of up to 256 source IPs per group (K) and its assigned ports P (`K×P`, at most 2,097,152 flows over all groups). This sustains a CPS higher than the port limit of one IP allows while keeping the 60-second quarantine. A finite `connections` at or below the assigned ports stays 1D, and each slot uses its own source IP. In 2D expansion, more than 256 consecutive IPs per group is a configuration error.
`--tcp-flow-report` can be used with port reuse and two-dimensional expansion. With reuse, it writes the records during the run through the BPF ringbuf.

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 1 --duration 120s --summary-json cps.json \
  --cfg '{"dst_ip":"192.0.2.2","flows":128,"bytes":"1024","connections":0,"cps":3000,"port_reuse_delay_ms":10000}'
```

XDPerf spaces the start opportunities for first SYNs evenly per worker and staggers their phases.
At most one start permit accumulates. A missed opportunity is discarded and not made up later in a burst. The exception is when [`--tcp-poll-interval`](#sleeping-between-sends---tcp-poll-interval) is set.
Retransmissions, data and FIN do not go through the CPS gate.
Opportunities discarded for lack of a slot or while waiting for quarantine do not use up connection attempts and do not extend the duration.
With a quarantine of H seconds and a connection lifetime of L seconds, a rough guide for the sustainable rate is at most `P/(H+L)` CPS.

The final log and `tcp` in the summary JSON record the following.
`started`, `established`, `done` and `failed` are cumulative and include the connections before reuse.

| Field | Meaning |
|---|---|
| `target_cps` | The configured target CPS |
| `poll_interval_us` | The value of `--tcp-poll-interval`. 0 means the worker does not sleep (summary JSON) |
| `cps_unmet` | true if start opportunities were discarded, or a SYN that got a permit was not built |
| `port_reuse_delay_ms` | Quarantine time (summary JSON) |
| `start_opportunities` | Number of start opportunities, expired ones included |
| `start_permits` | Permits given to the state transition of first SYNs |
| `start_dropped_late` | Opportunities that expired because the worker fell behind |
| `start_dropped_busy` | Opportunities where a full round of the owned slots found none free |
| `start_dropped_quarantine` | Opportunities where the next port of the probed owned slot was in quarantine |
| `start_dropped_scan` | Opportunities where the scan limit of 8 slots found no place to start |
| `start_dropped_service` | Opportunities discarded to give priority to existing connections when SYNs come back to back |
| `slots_in_use` / `peak_slots_in_use` | Slots in use from SYN_SENT to FIN_WAIT, and the maximum during the run |
| `port_reuses` | Times a first SYN was built successfully again on the same port |

Discards due to quarantine show a shortage in the owned slots. They do not prove that all ports are exhausted.
`port_exhausted` remains for compatibility, but it is false in this mode.
If a flow fails, XDPerf still writes the summary JSON and exits nonzero.

### Sleeping between sends (`--tcp-poll-interval`)

By default a worker keeps looking at its flows even when there is nothing to send, so each worker uses a full CPU core even at a low target CPS.
With a setting such as `--tcp-poll-interval 300us`, the worker sleeps for that long after each send pass (128 iterations or more).
Start opportunities that came in while it slept are sent together after it wakes.
Opportunities that have grown too old, for example when the worker wakes more than 5 ms late, are discarded and counted in `start_dropped_late`.

- Latency. Each stage of a connection, such as sending the request or the FIN, can be delayed by up to the set time, and SYNs are no longer evenly spaced. Any delay in waking up adds to this. Do not set it when you measure connection durations or need even start intervals.
- `flows`. Each connection holds its slot longer, so increase `flows`. For short connections with one exchange, `cps` × 30 ms is a guide (1,500 at 50,000 CPS). Connections with more exchanges or more data need more. If `flows` is too small, `peak_slots_in_use` equals `flows`, and start opportunities are counted in `start_dropped_late`, or in `start_dropped_busy` when `flows` is 8 or less per worker.
- Requirements. Every TCP variant needs `cps`, and packet variants cannot be mixed in. `CAP_SYS_ADMIN` is also required.
- Range. The value can be from the number of workers × 250us up to 10ms. If one worker can reach the target CPS, `--parallelism 1` uses less CPU.
- Large transfers. One send pass can send at most 4096 frames. When XDPerf estimates that this is not enough for the target CPS, it warns at startup. The estimate does not account for retransmissions or a small MSS on the peer.
- Records. The value is kept in `tcp.poll_interval_us` of the summary JSON. Start opportunities that arrive just before the end and cannot be sent, up to the set time + 5 ms, are counted neither in `start_opportunities` nor in `cps_unmet`.

The table below shows one 3-second run per setting of short connections with 1 worker, 256 slots, a 64-byte request and a 1,024-byte response, sent over veth inside one VM (kernel 7.0).
CPU is the usage of the whole VM, including the receiving server, converted to cores. Duration is the median and the 99th percentile from SYN to FIN.

| Target CPS | Default CPU | Default duration (us) | 300us CPU | 300us duration (us) | 1ms CPU | 1ms duration (us) |
|---|---|---|---|---|---|---|
| 1,000 | 1.0 | 28 / 79 | 0.15 | 122 / 526 | 0.07 | 206 / 1,338 |
| 5,000 | 1.0 | 31 / 74 | 0.23 | 104 / 511 | 0.14 | 410 / 1,558 |
| 20,000 | 1.2 | 28 / 81 | 0.47 | 130 / 512 | 0.42 | 436 / 1,555 |
| 50,000 | 1.5 | - | 1.0 | - | 1.0 | - |

The durations at 50,000 CPS are not listed: the load of the packet capture used for the measurement fills the slots and changes the result.
At 20,000 CPS with 1ms, and at 50,000 CPS with 300us and 1ms, all 256 slots filled up for short periods even without capture, and less than 1% of the start opportunities were discarded. With `flows` at 2048, nothing was discarded.

## Request and response exchanges

With `response_bytes`, each connection sends a request of `bytes` bytes and waits until it has received a response of `response_bytes` bytes from the peer.
It repeats this `rounds` times and then closes the connection.
It does not send the next request until the whole response has arrived, and it does not send FIN while it waits for a response.
When `--duration` ends the run or a signal starts the drain, however, it sends FIN at once, even while waiting for a response.
Responses that arrive after that are still counted, but the peer may see the last request as cut off.
`xdperf-sink -respond Q:R` is a peer program that returns R bytes for every Q-byte request.

```bash
# receiver: return 4000 bytes for every 1000-byte request
xdperf-sink -listen 10.0.0.2:5201 -respond 1000:4000

# sender: 8 connections × 10 exchanges
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":8,"bytes":"1000","response_bytes":"4000","rounds":10}'
```

| tcpflow.go setting | Default | Meaning |
|---|---|---|
| `response_bytes` | omitted | Response bytes per request, as a decimal string greater than 0. When it is set, `bytes` is the number of bytes per request |
| `rounds` | 1 | Exchanges per connection. 0 repeats until `--duration`, `--count` or `--infinite` (stopped by a signal). Requires `response_bytes` |
| `close` | `client` | `client` sends FIN after receiving the last response. `server` waits for the peer's FIN |
| `response_until_fin` | `false` | Send the request once and treat everything up to the peer's FIN as the response (HTTP/1.0 style) |
| `response_timeout_ms` | 10000 | While a flow waits for a response (and, with `close: "server"`, while it waits for the peer's FIN), a flow that receives neither data nor FIN for this long is failed with RST |

Other patterns are possible too:

| Pattern | Plugin settings | xdperf-sink |
|---|---|---|
| Download | `"bytes":"0","response_bytes":"1000000"` | `-respond 0:1000000` (sends once on connect) |
| HTTP/1.0 style | `"bytes":"1000","response_until_fin":true` | `-respond 1000:65536 -close-after 1` |
| Peer closes the connection | `...,"rounds":10,"close":"server"` | `-respond 1000:4000 -close-after 10` |
| Repeat for a set time | `...,"rounds":0` and `--duration 30s` | `-respond 1000:4000` |

A download sends no request and has only one exchange.
`rounds: 0` cannot be combined with `close: "server"` or with `connections`.
If a run with `rounds: 0` reaches `--count` and ends without a signal during the wait, connections stay open on the peer.
With `connections`, every connection does the same number of exchanges.
`close` and `response_timeout_ms` can be used only together with `response_bytes` or `response_until_fin`.
`xdperf-sink -close-after N` stops sending after N responses, reads and discards the remaining received data, and then closes the connection.
So it does not answer a request that is still being sent with RST.

`tcp final statistics` in the final log and `tcp` in `--summary-json` gain the following values.

| Field | Meaning |
|---|---|
| `rounds_done` | Number of completed exchanges |
| `response_bytes` | Bytes received as responses |
| `response_timeouts` | Flows that failed on a response timeout |
| `short_responses` | Flows where the peer sent FIN in the middle of a response |
| `peer_closed_early` | Flows where the peer sent FIN at a response boundary before all exchanges were done |

Flows counted in `short_responses` or `peer_closed_early` close normally, but if either count is 1 or more, the run exits nonzero.
A response timeout also counts as a flow failure and gives a nonzero exit.
In every case, `--summary-json` is written before the process exits.
The JSON summary of xdperf-sink gains `responses`, `response_bytes` and `respond_errors`.

With `--pps`, workers run in batches about every 10 ms; below 100 pps per worker, the interval is even longer.
Each flow waits for the next batch every time it receives a response, so on veth the interval between exchanges was 8 to 16 ms or more.
With neither `--pps` nor `--tcp-poll-interval` and a small number of flows, the gap between receiving a response and sending the next request is within a few microseconds.
An example that checks every pattern on veth is in [examples/tcp-exchange](../../examples/tcp-exchange/README.md).

## Saving the run result as JSON

With `--summary-json result.json`, XDPerf saves the final statistics as one JSON object.
The environment variable is `XDPERF_SUMMARY_JSON`.
It works for normal sending, for the receive server and for `--tcp-server`.

```bash
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --summary-json result.json \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":4,"bytes":"1000000"}'
```

`tcp` holds final values such as `flows`, `started`, `done`, `failed`, `port_exhausted`, `retransmits` and `window_stalls`, and `mixed` holds the statistics of the TX allocation and the RX diagnostics.
With `--tcp-server`, `tcp_server` holds values such as the number of completed connections and the bytes of received payload.
The top-level send and receive counts and the average PPS/bps come from the existing packet statistics map and do not include the frames or bytes of TCP flows.
Mixed RX counts only outer UDP, and in TCP server mode the top-level packet statistics are 0.
`reason`, `load_seconds`, `drain_linger_seconds`, `started_cps`, `established_cps` and `done_cps` in `tcp` have the same values as in the final log.
Each CPS divides the counter for the load period by `load_seconds` and leaves out connections established or completed during the drain.
`flows` is the number of concurrent slots, and `started` is the total number of connections started.
`elapsed_seconds` is the number of seconds from the end of initialization to shutdown, including the TCP drain time.
Numbers are JSON numbers, and keys are snake_case.

The file is written on a normal exit and on an exit by SIGINT/SIGTERM.
Even when TCP flows fail, when a connection is cut in the middle of an exchange or before the last exchange, or when records are lost during streaming output (`tcp.ringbuf_drops`), XDPerf writes the JSON and then exits nonzero.
If an error occurs during initialization, in a worker, in the final statistics or in CSV output, the file is not written and any previous file stays as it was.
If reading or writing the JSON fails, XDPerf exits nonzero, and a partly written file may remain.
Create the parent directory beforehand.
An existing file is overwritten, and `-` is treated as an ordinary file name.
For the range of every field, see the [CLI documentation](../cli.md#--summary-json).

# TCP flows with tcpflow.go

This Go Wasm plugin returns one `tcp_flow` variant and sends no UDP packets.
The host builds the TCP template using its route and neighbor tables.
Routes through an 802.1Q VLAN child add its tag with PCP 0.
Automatic 802.1ad routes are rejected; use a plugin returning `base_packet` for other VLAN protocols.

## Configuration

Pass these fields as JSON with `--cfg`:

| Field | Default | Meaning |
| --- | --- | --- |
| `dst_ip` | `192.168.110.2` | Destination IP literal (IPv4 or IPv6) |
| `tcp_port` | `5201` | Destination TCP port |
| `flows` | `4` | Number of flows, or concurrent slots with `connections` |
| `connections` | omitted | Total connection attempts; `0` requires `--duration`, `--count`, or `--infinite` |
| `cps` | `0` | Target initial connection attempts/second; zero uses closed-loop replenishment |
| `port_reuse_delay_ms` | `60000` | Quarantine after DONE/FAILED; zero uses the default, explicit values must be at least `1000` |
| `bytes` | `"65536"` | Bytes per connection as a uint64 decimal string; `"0"` requires `--count`, `--duration`, or `--infinite`, except for a download (`response_bytes` set) |

Zero or omitted tuning fields use the defaults below.

| Field | Default | Meaning |
| --- | --- | --- |
| `window_segs` | 32 | Maximum segments in flight per flow, 1..65535 |
| `mss` | automatic | MSS before subtracting TCP data options, 64..65535; automatic sizing respects MTU/frame limits |
| `rto_ms` | 200 | Positive retransmission timeout in milliseconds |
| `ip_id` | `flow` | IPv4 ID mode: `flow` or `shared`; empty uses the default |
| `port_base` | 10000 | First source port for the entire set; repetition cycles through ports up to 65535 |
| `src_ip` / `src_ip_count` / `dst_mac` | omitted | Optional explicit source IP range (`src_ip` + `dst_mac`, sweeping up to 256 consecutive IPs per group). Activates 2D `(src_ip, src_port)` expansion (up to 2,097,152 flows) when `connections` is `0` or exceeds the group's allocated ports |

Request/response fields are off by default; see [Request/response rounds](#requestresponse-rounds).

| Field | Default | Meaning |
| --- | --- | --- |
| `response_bytes` | omitted | Bytes the peer sends back per request, a decimal string above `"0"`; `bytes` then sizes each request |
| `rounds` | `1` | Request/response rounds per connection; `0` repeats until `--duration`, `--count`, or `--infinite`. Requires `response_bytes` |
| `close` | `client` | `client` sends FIN after the last response; `server` waits for the peer's FIN |
| `response_until_fin` | `false` | One request; the response is everything up to the peer's FIN |
| `response_timeout_ms` | 10000 | Reset a flow that receives no data or FIN for this long while it waits for a response or, with `close: "server"`, for the peer's FIN |

The host uses the largest group RTO for linger and drain timeout.
Retry counts remain engine constants.

## Run

Build from the repository root:

```bash
make build
```

On the peer, start the TCP sink:

```bash
out/bin/xdperf-sink -listen 192.0.2.2:5201
```

On the sender, use an interface with a route to the peer:

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --tcp-flow-report flows.csv \
  --cfg '{"dst_ip":"192.0.2.2","tcp_port":5201,"flows":4,"bytes":"65536","window_segs":8,"mss":1024,"port_base":12000}'
```

For a veth peer, run the sink as root with `-xdp-pass-dev <peer-veth>` so it can receive XDP traffic.
TCP replies are handled automatically; `--recv` is unnecessary.
The sink prints connection and byte totals on exit (Ctrl-C).

Finite TCP-only sets need neither `--count` nor `--duration`; they finish when all flows complete.
`--count N` limits TX worker frames, including SYN, data, FIN, retransmissions, probes, and RST.
RX replies and idle/build failures do not consume this budget.
All flows can finish before the limit.
At the frame limit, the sender waits 2×RTO and warns if flows remain unfinished.
A signal during this wait starts a FIN drain. A second signal during drain resets open flows with RST.
These closing frames fall outside the limit.
Unfinished flows alone do not change the exit status.
Failed flows, short responses, early peer closes and dropped streaming `--tcp-flow-report` records (`tcp.ringbuf_drops`) cause a nonzero exit.
To stream for a fixed duration, add `--duration 10s` and set `"bytes":"0"`; TCP-only duration needs no PPS.
Count and duration cannot be explicitly combined.

Standalone `--tcp` has been removed; use this plugin to send TCP flows.
See the [variant guide](../../docs/ja/mixed_variants.md) for SDK details.

## Repeat connections

Add `"connections":1000` to attempt 1,000 connections in total, using `flows` as the concurrency limit:

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 1 --tcp-flow-report connections.csv \
  --cfg '{"dst_ip":"192.0.2.2","flows":4,"bytes":"1024","connections":1000}'
```

Omitting `connections` preserves one connection per flow.
A positive value includes failed attempts; `0` requires `--duration`, `--count`, or `--infinite` and keeps starting connections until the run ends.
Each slot repeats its byte target and template after the previous connection finishes or fails.
Duration and signals stop new starts and drain existing connections.
Reaching `--count` alone starts the 2×RTO wait described above. A signal during that wait still starts a drain.
Repetition rejects unlimited bytes (`"0"`), and can be combined with packet variants, multiple TCP variants, and `--count`.

The group can use up to `65536 - port_base` ports (55,536 at the default base).
A 1D pool holds one state per allocated port. A 2D grid holds one state for each (source IP, port) pair.
Each slot cycles through its own sequence of (source IP, port) pairs after DONE or FAILED, waiting for quarantine expiry when needed.
Valid retransmitted FINs on DONE entries are ACKed and extend the quarantine.
State memory is bounded by the number of allocated pairs, even when the attempt limit exceeds its capacity.
Slots do not borrow ports from other slots; a quarantine wait does not imply global port exhaustion.
If `flows` exceeds the pool size in a reuse configuration, the effective concurrency is reduced to the pool size.

The quarantine exists only during a run.
Use a dedicated netns and a fresh port range or source IP between runs to avoid old tuples and host port conflicts.
Reserving `ip_local_reserved_ports` prevents automatic allocation but cannot prevent explicit binds.
The concurrency limit does not bound peer TIME_WAIT or LB conntrack entries.
Shorter quarantine values require validation against delayed traffic and the peer or CT/NAT state on the path.

A positive `cps` requires `connections` and rejects `--pps`.
Workers share the start/end clock and stagger initial SYN opportunities; retransmissions, data and FIN continue independently.
Missed opportunities are discarded without consuming the attempt limit or extending duration.
By default each worker can use at most one outstanding opportunity and never catches up with a burst.
With `--tcp-poll-interval` workers sleep between TX runs to save CPU and send the starts that fell due meanwhile together; `flows` must then be larger, about `cps` × 30 ms for short connections.
With connection lifetime L and quarantine H in seconds, the sustainable rate is approximately at most `pool_size / (H + L)`.

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 2 --duration 120s --summary-json cps.json \
  --cfg '{"dst_ip":"192.0.2.2","flows":128,"bytes":"1024","connections":0,"cps":3000,"port_reuse_delay_ms":10000}'
```

Periodic output reports achieved start, establishment, and completion CPS from counter deltas and actual elapsed time.
Final CPS covers the load period; load and drain/linger durations are logged separately with the stop reason.
`started` counts connections whose first SYN was successfully built; `syn_sent` includes retransmissions.
Counters remain cumulative across reuse.
`slots_in_use` and `peak_slots_in_use` include SYN_SENT through FIN_WAIT and exclude quarantined terminal entries.
The final log and summary JSON include `target_cps`, `port_reuses`, `start_opportunities`, `start_permits`, `cps_unmet`, and `start_dropped_late`, `start_dropped_busy`, `start_dropped_quarantine`, `start_dropped_scan`, `start_dropped_service`.
These drop reasons distinguish worker delay, busy owned slots, quarantine waits, the eight-slot scan limit and iterations reserved for existing connections.
After each new SYN, at least one iteration services data, retransmissions or FIN; a separate SYN cursor preserves normal round-robin order.
`port_exhausted` remains false because repetition waits for quarantine expiry.
CSV remains available for finite attempts within the port capacity, with the connection number in `flow`.
`--tcp-flow-report` also works with port reuse and 2D grids: evicted terminal states stream through a 16 MiB BPF ringbuf into the CSV during the run, and remaining entries are swept on shutdown (`flow` holds the connection number `j`, or `<group>:<j>` with multiple TCP groups; any `ringbuf_drops` fail the run after writing the CSV and summary JSON).
Source-IP `variable_params` (and `src_ip`/`src_ip_count`/`dst_mac`) work with `cps` and port reuse: when `connections` is `0` or exceeds the group's allocated ports, up to 256 distinct source IPs per group expand the pool into a 2D `(src_ip, src_port)` grid (up to 2,097,152 total flows). Within allocated ports, 1D mode uses one port per connection and assigns per-slot source IPs.
Runs with failed connections still write the summary JSON and exit non-zero.

## Request/response rounds

With `response_bytes`, each connection sends a request of `bytes`, waits for `response_bytes` from the peer, and repeats `rounds` times before it closes.
The client never sends the next request before the whole response has arrived, and does not send FIN while a response is pending.
The exception is the drain at the end of `--duration` or on a signal: it sends FIN at once, still counts response bytes that arrive afterwards, and the peer may see the last request cut short.
`xdperf-sink -respond Q:R` is a matching peer: it writes R bytes after every Q request bytes.

```bash
# peer: answer every 1000-byte request with 4000 bytes
out/bin/xdperf-sink -listen 192.0.2.2:5201 -respond 1000:4000

# sender: 8 connections x 10 rounds
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --cfg '{"dst_ip":"192.0.2.2","flows":8,"bytes":"1000","response_bytes":"4000","rounds":10}'
```

Other shapes:

| Shape | Plugin fields | Peer |
| --- | --- | --- |
| Download | `"bytes":"0","response_bytes":"1000000"` | `-respond 0:1000000` writes once on accept |
| HTTP/1.0 style | `"bytes":"1000","response_until_fin":true` | `-respond 1000:65536 -close-after 1` |
| Peer closes | `...,"rounds":10,"close":"server"` | `-respond 1000:4000 -close-after 10` |
| Until the deadline | `...,"rounds":0` plus `--duration 30s` | `-respond 1000:4000` |

A download sends no request and has exactly one round.
`rounds: 0` cannot be combined with `close: "server"` or `connections`.
When `--count` ends a run without a signal during the wait, `rounds: 0` flows can remain open on the peer.
With `connections`, every connection repeats the same rounds.
`close` and `response_timeout_ms` require `response_bytes` or `response_until_fin`.

The final `tcp final statistics` log and `--summary-json` add `rounds_done`, `response_bytes`, `response_timeouts`, `short_responses`, and `peer_closed_early`.
A response timeout sends RST and fails the flow.
A peer FIN that cuts a response short counts as `short_responses`; a peer FIN at a response boundary before all rounds are done counts as `peer_closed_early`.
Those flows end cleanly, but the run exits non-zero.
These runs still write `--summary-json` before they exit non-zero.

With `--pps`, workers run in batches about every 10 ms (less often below 100 pps per worker).
A flow then waits for the next batch after each response: on veth, the gap between rounds was 8 to 16 ms or more.
Without `--pps` and `--tcp-poll-interval`, the next request follows the response within microseconds at low flow counts.
See [examples/tcp-exchange](../../examples/tcp-exchange/README.md) for a veth run of every shape.

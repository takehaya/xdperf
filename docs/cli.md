# CLI Options Reference

## Commands

```shell
xdperf <command> [options]
```

| Command | Alias | Description |
|---------|-------|-------------|
| `run` | `r` | Run the traffic generator (send or receive mode) |
| `probe` | `p` | Probe XDP capabilities of a network device |
| `check` | `c` | Compare what arrived with what was meant to be sent |

## Environment Variables

Every option defined for `run`, `probe` and `check` accepts an environment variable.
Use `XDPERF_` followed by the long option name in uppercase, replacing hyphens with underscores.
Aliases use the same variable as the long option.
Values take precedence in this order: **CLI flag > environment variable > default**.
A required option such as `--device` can be supplied through its environment variable.

| Option | Environment variable | Example value |
|--------|----------------------|---------------|
| `--device`, `-d` | `XDPERF_DEVICE` | `eth0` |
| `--plugin`, `-p` | `XDPERF_PLUGIN` | `simpleudp.go` |
| `--count`, `-c` | `XDPERF_COUNT` | `100k` |
| `--send`, `-s` | `XDPERF_SEND` | `false` |
| `--duration`, `-t` | `XDPERF_DURATION` | `10s` |
| `--tcp-flow-report` | `XDPERF_TCP_FLOW_REPORT` | `flows.csv` |
| `--tcp-poll-interval` | `XDPERF_TCP_POLL_INTERVAL` | `300us` |
| `--summary-json` | `XDPERF_SUMMARY_JSON` | `result.json` |
| `--otlp-interval` | `XDPERF_OTLP_INTERVAL` | `5s` |
| `--json`, `-j` (`probe`), `--json` (`check arrival`) | `XDPERF_JSON` | `true` |
| `--expect` (`check arrival`) | `XDPERF_EXPECT` | `expect.json` |

Values use the same formats and validation as CLI flags, including count/PPS suffixes and Go durations.
Set booleans to `true` or `false`; a CLI flag such as `--recv=false` overrides an environment value of `true`.
`XDPERF_CAPTURE` takes several captures separated by commas, so give a path that contains a comma with `--capture`.
Explicit `--tcp-mss`, `--tcp-rto`, `--tcp-vlan-id`, `--tcp-vlan-pcp`, `--tcp-vlan-proto`, `--tcp-tunnel`, `--tcp-respond`, `--tcp-close-after`, or `--tcp-respond-file` requires `--tcp-server`, including when supplied through `XDPERF_TCP_*`.
Even explicit zero or default values are rejected without the responder.

```shell
# Set variables in the privileged process so sudo does not filter them out.
sudo env XDPERF_DEVICE=eth0 XDPERF_COUNT=100k xdperf run

# A flag overrides the environment: send 1m packets through eth0.
sudo env XDPERF_DEVICE=eth0 XDPERF_COUNT=100k xdperf run --count 1m
```

Legacy field-based names that differ from this rule (such as `XDPERF_PLUGINNAME`, `XDPERF_PLUGINPATH`, and `XDPERF_SENDER`) are not supported; these values were previously overwritten by CLI defaults.
Use `XDPERF_PLUGIN`, `XDPERF_PLUGIN_PATH`, and `XDPERF_SEND` instead.
Logger-only variables remain supported: `XDPERF_LOGGERCONFIG_JSON`, `XDPERF_LOGGERCONFIG_NOCOLOR`, `XDPERF_LOGGERCONFIG_VERBOSE`, `XDPERF_LOGGERCONFIG_QUIET`, and `XDPERF_LOGGERCONFIG_ADDCALLER`.
All logger settings default to `false` or `0`; `--debugmode` greater than zero sets logger verbosity to `1`.

## Probe Command Options

| Option | Short | Required | Default | Description |
|--------|-------|----------|---------|-------------|
| `--device` | `-d` | **Yes** | - | Network interface name to probe |
| `--json` | `-j` | No | `false` | Output results in JSON format |

On Linux 6.3+, `probe` reads `xdp-features` through the `netdev` generic netlink family.
It does not load or attach BPF programs, reconfigure NIC queues, or send test packets.
Existing XDP program IDs and attachment modes are still reported.

| Result | Feature |
|--------|---------|
| `xdp_driver_mode` | `NETDEV_XDP_ACT_BASIC` |
| `xdp_generic_mode` | Always `true` (kernel generic XDP) |
| `xdp_offload_mode` | `NETDEV_XDP_ACT_HW_OFFLOAD` |
| `live_frame_mode` | `NETDEV_XDP_ACT_NDO_XMIT` |

Live-frame `XDP_TX` uses the device's `ndo_xdp_xmit` callback, as described in the [kernel implementation](https://github.com/torvalds/linux/blob/v6.3/net/bpf/test_run.c#L291-L305).
For veth, `NDO_XMIT` is advertised only when its peer has XDP or GRO enabled.
These results describe advertised capabilities; they do not verify successful packet delivery or BPF permissions.
JSON output adds `xdp_features`, the raw unsigned 64-bit feature mask from the kernel (including zero).
The bit values are BASIC=1, REDIRECT=2, NDO_XMIT=4, XSK_ZEROCOPY=8, HW_OFFLOAD=16, RX_SG=32, and NDO_XMIT_SG=64.

Only when the `netdev` family is absent does `probe` fall back to attaching a temporary pass program in native and generic mode.
Each attach and detach completes synchronously before the next operation; a slow driver can therefore block the command.
This fallback requires root privileges and can reconfigure NIC queues, so use it only on an idle test interface.
Its live-frame check runs an unattached `XDP_DROP` program on loopback: it sends no packets and checks only kernel live-frames API support, not the target device's `ndo_xdp_xmit` capability.
The fallback omits `xdp_features` and cannot detect hardware offload support unless an offloaded program is already attached.
Other netlink errors, including missing feature attributes, are returned without attempting an attach.

## Check Command

`xdperf check <kind>` runs on the receiving side and compares what arrived with
what the sender was meant to send.

| Kind | Compares | Needs |
|------|----------|-------|
| `timing` | When each packet arrived, with the intended schedule | A device to attach XDP to (root) |
| `arrival` | Where each flow arrived and the bytes its frames carry, with an expectation file | Captures of the receiving ports |

### `check timing`

Records the arrival time of every untagged IPv4/UDP packet without IP options
to one destination port, then drops it; other traffic passes. It prints
`ready <clock>` once it is receiving. It stops when `--count` packets have
arrived, on a line or end of input on stdin, or on SIGINT, SIGTERM, SIGHUP or
SIGQUIT, and then prints one CSV row.

Started with `&` in a script or under `nohup`, stdin is `/dev/null`, so it stops
right after starting. Give it a stdin that stays open, such as bash's
`exec 3> >(xdperf check timing ...)`, and close that descriptor to stop it.
See the [measurement guide](ja/tx_schedule_measurement.md) (Japanese) for the columns.

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--device` | `-d` | - | Receiving interface (required unless `--header` is given) |
| `--port` | - | `5678` | UDP destination port to record |
| `--clock` | - | `auto` | Timestamp source: `hw` (NIC receive time), `sw` or `auto`, which prefers `hw` |
| `--count` | `-c` | - | Packets the sender sends (e.g., `100k`); needed for the `err_*` columns |
| `--schedule` | - | - | Intended schedule, the same JSON as the plugin's `schedule` setting |
| `--raw` | - | - | Also write the sorted arrival times to this file (little-endian uint64, ns) |
| `--drop-only` | - | `false` | Drop matching packets without recording or counting them; cannot be combined with `--count` |
| `--header` | - | `false` | Print the CSV column names and exit |

### `check arrival`

Reads captures of the receiving ports and an expectation file, and compares
them at three levels. Each level is stricter than the one before:

| Level | Passes when |
|-------|-------------|
| `total` | The number of frames equals the sum of the expected counts |
| `flow_counts` | Every flow has its expected number of frames, wherever they arrived |
| `arrival` | Every frame arrived at a capture its flow allows, and carries the expected bytes |

The command exits non-zero when a level fails. A device that exchanges the
destinations of two flows passes `total` and `flow_counts` and fails `arrival`.

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--expect` | - | - | Expectation file (required) |
| `--capture` | - | - | `<name>=<pcap file>`, the frames one receiving port saw; repeat for every port, at least one is required (pcap or pcapng, whole frames) |
| `--json` | `-j` | `false` | Output the report in JSON format |

The expectation file names the flows. `key` says where a frame carries the
bytes that identify its flow; the device under test must not rewrite them.
Offsets count from the first captured byte, or back from the end of the frame
with `"from": "end"`.

```json
{
  "key": {"offset": 34, "length": 2},
  "flows": [
    {"name": "sport-2000", "key": "07d0", "at": ["x"], "count": 100, "bytes": [
      {"name": "IPv4 destination", "offset": 30, "hex": "0a 00 09 09"}]},
    {"name": "sport-2008", "key": "07d8", "at": ["y"], "count": 100}
  ]
}
```

- `at` lists the captures the flow may arrive at.
- `count` is the number of frames expected. Without it the flow needs at least one frame, and `total` is `skipped`.
- `bytes` lists the bytes every frame of the flow must carry. A `bytes` list next to `key` applies to every flow.

Frames whose key belongs to no flow are reported as `unknown_frames` and do not
fail the check; filter the capture to leave them out. Write the expectation
from the specification and the intended routing, not from the code that
generates or forwards the traffic: an expectation derived from that code
repeats its mistakes. See [examples/check-arrival](../examples/check-arrival/).

## Run Command - Operating Modes

For packet traffic, `xdperf run` uses the modes below.
`--tcp-server` and plugin-driven TCP traffic have additional rules described
in [TCP and mixed modes](#tcp-and-mixed-modes).

| Mode | Flags | Description |
|------|-------|-------------|
| **Client Mode** | `--send=true` (default) | Send packets using WASM plugin |
| **Server Mode** | `--send=false --recv=true` | Receive and count packets |
| **Both Mode** | `--send=true --recv=true` | Send packets and count received packets |

**Client Mode** loads a WASM plugin to generate packet templates, writes them to eBPF maps, and transmits packets via XDP. Supports PPS rate limiting and parallel execution.

**Server Mode** attaches an XDP program to the NIC to count incoming packets. With `--swap-resp`, it acts as an echo server (swaps MAC/IP and sends back). No plugin required.

| `--send` | `--recv` | `--swap-resp` | Behavior |
|----------|----------|---------------|----------|
| true | false | - | Send only (default) |
| true | true | false | Send + count received |
| true | true | true | Send + echo received |
| false | true | false | Count received only |
| false | true | true | Echo server |

## Option Reference

| Option | Short | Required | Default | Description |
|--------|-------|----------|---------|-------------|
| `--device` | `-d` | **Yes** | - | Network interface name (e.g., `eth0`, `ens4`) |
| `--rx-device` | - | No | same as TX | Packet client only: count on another device; implies `--recv` |
| `--xdp-mode` | - | No | `auto` | Attach mode: `auto` (fallback to generic), `native`, or `generic` |
| `--wasm-cache-dir` | - | No | user cache + `xdperf/wasm` | WASM compilation cache directory |
| `--count` | `-c` | *Conditional* | - | TX worker frame limit (e.g., `1000`, `100k`, `1m`) |
| `--duration` | `-t` | *Conditional* | - | Duration to send packets (e.g., `10s`, `1m`, `500ms`) |
| `--pps` | - | No | unlimited | Target packets per second (e.g., `100k`, `1m`) |
| `--parallelism` | `-l` | No | `1` | Number of parallel sending threads |
| `--cpu-mode` | - | No | `auto` | NUMA-aware CPU pinning: `auto`, `local`, `balanced`, `node:<N>`, or a CPU list (e.g., `0,2,4,6`) |
| `--send` | `-s` | No | `true` | Run in send mode |
| `--recv` | `-r` | No | `false` | Run in receive mode |
| `--swap-resp` | `--swap` | No | `false` | Swap response packets (for echo server) |
| `--show-nic-stats` | - | No | `false` | Show NIC-level statistics |
| `--summary-json` | - | No | disabled | Write final statistics to a JSON file |
| `--plugin` | `-p` | No | `simpleudp.tinygo` | Plugin name in format `<name>.<language>` |
| `--plugin-path` | `-P` | No | `/usr/local/share/xdperf/plugins` | Directory containing plugin files |
| `--plugin-language` | `-L` | No | (auto-detected) | Plugin language (`go`, `tinygo`, or `c`) |
| `--plugin-config` | `--cfg` | No | - | Plugin configuration in JSON format |
| `--plugin-config-path` | `--cfgpath` | No | - | Path to JSON configuration file |
| `--debugmode` | `-D` | No | `0` | Debug output (0: off, 1 or more: on) |
| `--infinite` | - | No | `false` | Send until interrupted, at maximum speed unless the plugin sets a schedule |
| `--batch-size` | - | No | `256` (`8` for TCP with `cps` on veth) | Syscall batch size tuning |
| `--otlp-endpoint` | - | No | - | OTLP gRPC endpoint (`host:port`) to export metrics. Empty to disable |
| `--otlp-interval` | - | No | `10s` | OTLP metrics export interval |
| `--otlp-insecure` | - | No | `false` | Use insecure (plaintext) gRPC connection for OTLP export |
| `--otlp-attributes` | - | No | - | Additional OTLP resource attributes (`key=value,key=value`) |

## TCP and Mixed Modes

TCP senders use `--plugin tcpflow.go` or another plugin returning `kind: "tcp_flow"`.
TCP-only sets and mixed packet/TCP sets share the mixed engine.
Standalone `--tcp` and its client flags have been removed.
`--tcp-server` receives without a plugin or TX workers.
See [tcpflow.go settings](../plugins/tcpflow.go/README.md) for window, MSS, RTO, IP ID and source-port defaults.

| Option | Default | Meaning |
|--------|---------|---------|
| `--tcp-flow-report` | disabled | CSV path for each TCP flow’s final ledger. Port reuse starts streaming after setup. Other runs write at shutdown. |
| `--tcp-poll-interval` | `0` | Sender only: sleep this long between TX runs instead of polling the flows continuously, from 250us per worker to 10ms. Saves CPU at connection rates below the maximum, but every step of a connection may wait this long, and `flows` must be larger, about `cps` × 30 ms for short connections. Requires `cps` in every TCP variant, no packet variants, and `CAP_SYS_ADMIN` |
| `--tcp-server` | `false` | XDP responder; implies receive-only mode |
| `--tcp-listen` | `:5201` | Responder address `[ip]:<port\|lo-hi>[,<port\|lo-hi>...]`; omitted IP = any IPv4, `[::]:...` = any IPv6. Startup fails if a live host TCP connection (`ESTABLISHED`/`SYN_SENT`/`SYN_RECV`/`CLOSE_WAIT`, or a closing socket still owned by a process) on that address (or on `--device` and links stacked on it—bridge/bond/team masters, VLANs, macvlan, ipvlan—when omitted/`[::]`) uses a listened port; exclude active ports with list ranges, and see startup warnings for unowned closing host sockets, `LISTEN` sockets, or `net.ipv4.ip_local_port_range` overlap. This stacked-link walk does not see addresses behind Open vSwitch bridges (a device enslaved to `ovs-system`), and in `--tcp-tunnel` mode it does not check the inner addresses of VXLAN, GENEVE, and unbound GRE/IPIP tunnels |
| `--tcp-max-conns` | `262144` | Responder LRU flow-table size |
| `--tcp-sweep-after` | `max(65*rto, 2s)` | Retire idle `SYN_RCVD`, `LAST_ACK`, `FIN_WAIT`, and `TIME_WAIT` entries |
| `--tcp-ack-every` | `1` | ACK every N in-order data segments (1..255); PSH/FIN/out-of-order get immediate ACKs |
| `--tcp-mss` | MTU-sized, 1448 IPv4 / 1428 IPv6 | Responder only: advertised MSS, minimum 64 |
| `--tcp-rto` | `200ms` | Responder only: stale-flow retention timeout basis |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | `0` / `0` | Set the outer VID and the PCP for restored tags. A nonzero VID also tags replies to untagged frames (veth/RX offload). VID 0 passes tagged frames to the kernel unless `--tcp-tunnel` is set |
| `--tcp-vlan-proto` | `802.1q` | Restore a stripped outer tag with TPID `802.1q` (0x8100) or `802.1ad` (0x88a8). Values are case-insensitive, including in `XDPERF_TCP_VLAN_PROTO`. Tags already present retain their TPID and priority. |
| `--tcp-tunnel` | `false` | Answer the inner TCP destination in QinQ, VXLAN, GENEVE, GTP-U, GRE v0 with an optional symmetric key, IPIP/SIT or single-label MPLS. Unsupported envelopes pass to the kernel. |
| `--tcp-respond` | disabled | Responder only: single-segment response mode `Q:R` (send `R` bytes after every `Q` request bytes, `1 <= R <= min(effective_mss - 12, 2048)`, reserving 12 bytes for RFC 7323 Timestamps; supports case-insensitive `k`/`m`/`g` suffixes; requests are served one at a time; reports `responses`, `response_bytes`, `resp_too_large`, `resp_retransmits` and `resp_wnd_suppressed`; use `xdperf-sink -respond` for larger responses; on veth (with kernel-TCP peers) or in generic mode, keep `R` no larger than the last request segment's payload (with a one-segment request, `R <= Q`); see below and [design_xdp_tcp.md](ja/design_xdp_tcp.md) section 12) |
| `--tcp-close-after` | `0` | Responder only: piggyback `FIN` on the N-th sent response (`0..4294967295`; `0` = keep open until peer closes; requires `--tcp-respond`). Active-close flows stay in `TIME_WAIT` until `--tcp-sweep-after`, bounding the sustained rate before LRU eviction to about `tcp-max-conns / sweep-after` (see below) |
| `--tcp-respond-file` | disabled | Responder only: regular file of exact `R` bytes (checked via `os.Stat` before reading) to send as the response payload (default all-zero; requires `--tcp-respond`) |

For QinQ with an offloaded S-tag (VID 100) and a visible C-tag (VID 200), use
`--tcp-server --tcp-tunnel --tcp-vlan-id 100 --tcp-vlan-proto 802.1ad`.
With a nonzero VID and `--tcp-tunnel`, the responder can treat a lone C-tag with a different VID as the inner tag.
On veth this works for either outer protocol. On other devices the matching RX offload must be active at startup.
For `802.1q`, look for `rx-vlan-hw-parse` in the log (`rx-vlan-offload` in `ethtool -k`). For `802.1ad`, look for `rx-vlan-stag-hw-parse`.
Check `vlan_proto`, `infer_qinq` and `infer_qinq_reason` in the startup log.
If detection fails, the responder disables this inference.
When inference is off, two tags are visible, or the only visible tag is an S-tag, a mismatched outer VID passes to the kernel and increments `vlan_mismatch`.

When inference is on, a single C-tag from another VLAN looks identical to QinQ with its outer tag stripped.
Keep both tags in the frame if their VIDs are equal.
An address on a stacked VLAN such as `eth0.100.200` can trigger the ARP/NDP warning even when neighbor resolution works.
The address check only inspects the device and its direct VLAN children.

For tunneled TCP, set `--tcp-listen` to the **inner destination IP and port**. The responder uses both outer IP addresses to distinguish flows. Neither address is a listen filter.
For example, if a VXLAN endpoint at `10.0.0.2` carries SYNs to `192.168.0.2:5201`, use `--tcp-listen 192.168.0.2:5201`.
An inner address can be absent from the outer device. For L2 tunnels the responder passes inner ARP and IPv6 ND to the kernel.
Provide a kernel tunnel interface that can answer them or configure static neighbors on the peer.
The responder parses one tunnel layer. Nested tunnels such as VXLAN inside GRE pass to the kernel.

GRE replies echo the key, so use the same key in both directions.
Linux ip6gre and ip6tnl may include one 8-byte encapsulation-limit Destination Options header.
GRE with checksum, routing or sequence flags, outer IPv4 options or fragments, and other outer IPv6 extension headers cause `XDP_PASS` even for a listened port.
The final statistics and `--summary-json` under `tcp_server` include `vlan_mismatch` and `tunnel_unsupported`.
The latter counts these unsupported envelopes when the tunnel protocol or UDP tunnel port is identifiable, before matching the inner TCP port.
With `--tcp-tunnel`, XDP clamps the advertised MSS for each SYN to fit the headers.
If the MTU leaves less than 64 bytes for the MSS, the responder drops the SYN and increments `mtu_drops`.
After timestamp negotiation, a missing timestamp on an otherwise valid ACK increments `ts_missing`.
A duplicate timestamp option or one with a length other than 10 counts as `bad_length`.

The responder accepts duration without PPS and rejects `--swap-resp`,
`--rx-device`, `--count`, and `--infinite`.
The status line shows per-second `busy_drops` and `paws_drops` when either increases.
With `--tcp-respond`, it also shows cumulative totals for `responses`, `response_bytes`, `resp_retransmits`, `resp_too_large` and `resp_wnd_suppressed`, including zeros.
The first two totals count each new response once and exclude retransmissions.
`resp_wnd_suppressed` counts each resend withheld because the scaled receive window is smaller than the outstanding response.
The initial response can still be sent into a small window and does not increment this counter.

With `--tcp-respond Q:R`, `--tcp-tunnel` warns at startup using the worst-case overhead of each enabled tunnel kind plus Timestamps, naming any kinds that exceed device MTU together with the largest `R` that fits each named kind.
At runtime, `R` plus sent TCP options must fit the peer's SYN MSS (default 536 IPv4 / 1220 IPv6 when omitted or when a malformed-length MSS option is ignored) and the reply frame must fit device MTU; otherwise the segment is accepted as a whole without sending a response and `resp_too_large` is counted.
Requests are served one at a time: while a response is unacknowledged, new request bytes are not accepted and resend the outstanding response carrying `ack = rcv_nxt`; when the response fits and an accepted segment crosses a `Q` boundary, only the bytes up to that boundary are accepted and acknowledged so collapsed or coalesced requests are answered one `Q` at a time on peer retransmission (roughly one peer RTO per extra single-segment request, or one `Q` per fast-retransmit/NewReno recovery episode for multi-segment streams), while clients that wait for each response (`tcpflow.go` with `response_bytes`, `xdperf-sink` request/response, `curl --http1.0`) are unaffected.
`Q` should match the request size; when `Q` is smaller than one request segment, the rest of the segment waits for the peer's retransmission.
Out-of-order data gets a pure duplicate ACK (except when a `FIN_WAIT` segment acks only response data and triggers a `FIN+ACK` resend); an in-order `FIN` carrying duplicate data while a response is unacknowledged answers with the response plus our `FIN`, and abnormal PAWS-reject, challenge-ACK, and `ack > snd_nxt` replies also carry the unacknowledged response or our `FIN` instead of a bare ACK whenever one is unacknowledged.
Pure ACKs before `snd_una` are ignored, and pure ACKs at `seq >= rcv_nxt` in `ESTABLISHED` do not resend unless the unacknowledged response was sent into or withheld from a scaled window `< R` (in which case the first pure ACK opening the window to `>= R` resends it once); duplicate data, `seq < rcv_nxt` keepalives, and pure dup ACKs in `FIN_WAIT`/`LAST_ACK` resend when the scaled window is `>= R` (`resp_retransmits`).
Counter increments are staged until the reply builds, so a failed build changes no existing flow's state and no counter except `build_errors`; see [design_xdp_tcp.md](ja/design_xdp_tcp.md) section 12.
The response is built in place: the frame of the segment that completes the request is grown or trimmed with `bpf_xdp_adjust_tail`, so when `R` exceeds that segment's payload the receive buffer needs tailroom for `R` minus the payload of the segment that completed the request, not `R - Q`. Physical NIC RX buffers in native XDP mode (2 KiB or page-sized) and `BPF_PROG_RUN` live frames have enough room, whereas in generic XDP mode the tailroom depends on the driver, and on veth the kernel copies cloned TCP segments from a kernel stack (`curl`, `socat`) into a buffer sized to the packet, leaving less than 64 bytes of tailroom. Growing past the available tailroom fails with `build_errors` (delivering a response only if a retransmission happens to land in a larger buffer), so a request split over several segments can fail even with `R <= Q` (for example `2k:1k` on veth when the last segment carries 600 B). On veth with kernel-TCP clients or in generic XDP mode, keep `R` no larger than the last request segment's payload (with a one-segment request, `R <= Q`), use native XDP on a physical NIC, or use `xdperf-sink -respond`.
On veth or in generic XDP mode (including when selected by `--xdp-mode auto`), the responder warns once at startup if `R` exceeds 64 bytes.
With `--tcp-close-after`, each completed connection leaves a `TIME_WAIT` entry until the sweeper retires it after `--tcp-sweep-after` (default `max(65*rto, 2s)` = `13s` at `--tcp-rto 200ms`, checked every `1s`), so the sustained connection rate without LRU eviction is bounded by about `tcp-max-conns / sweep-after` (at defaults, `262144 / 13s ≈ 20,165 CPS`, or `262144 / (13s + 1s) ≈ 18,725 CPS` including the `1s` sweep interval; size `--tcp-max-conns >= CPS * (sweep-after + 1s)` or lower `--tcp-sweep-after` for higher active-close CPS).

Without `--infinite`, an explicit `--count` limits TX worker frames across packets and TCP, including SYN, data, FIN, retransmissions, probes and RST.
RX replies, idle iterations, and build failures do not consume the budget.
The mixed count limit is at most 9223372036854775807.
Closing frames sent during duration/signal drain or abort are outside this count limit.
If all TCP flows finish first, the run ends below the limit.
At the frame limit, the sender waits 2×RTO and warns if flows remain unfinished.
A signal during this wait starts a FIN drain. A second signal during drain resets open flows with RST.
Unfinished flows alone do not change the exit status.
Failed flows, short responses, early peer closes and dropped streaming `--tcp-flow-report` records (`tcp.ringbuf_drops`) cause a nonzero exit.
Finite TCP-only sets need neither count nor duration, and TCP-only duration needs no PPS.
A zero-byte (unlimited) flow requires count, duration, or `--infinite`.
Sets containing packets require count, duration, or `--infinite` (with `--count` as the packet Diff pool size); duration with packets requires PPS.
`--infinite` runs at maximum speed (ignoring `--pps`, except when `cps` is set which rejects `--pps`) until SIGINT/SIGTERM or all TCP flows complete, draining open TCP flows cleanly; TCP-only sets reject `--count`.
PPS limits TX iterations, including TCP iterations that send nothing.
Mixed mode rejects `--rx-device` and `--swap-resp`.
The packet Diff pool remains `min(count, 131072 × parallelism)` and count must be at least parallelism when specified.
The plugin supplies destinations, flow counts, byte targets and TCP tuning settings.
Use `--recv` to count packet replies; TCP replies are always processed.

The CSV columns are `flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked`.
`tx_pkts + rx_replies` counts frames handed to XDP_TX, before any downstream
loss; `tx_data + tx_rtx` counts data segments including retransmissions.
UDP is absent from this ledger. See the [TCP guide](ja/tcp_stream.md) for details.

See the [mixed-traffic guide](ja/mixed_variants.md) for `base_packet`,
encapsulation, timestamps, payload patterns, and per-flow variable parameters.
It also describes deferred BPF loading and startup costs.
The [RX diagnostic table](ja/tcp_stream.md#混合モードの-rx-診断) explains the
`rx_parse_failed`, `rx_port_outside`, `rx_tuple_mismatch`, `rx_neighbor`,
`rx_other`, and `rx_invalid_tcp` counters; these are classifications, not a
measurement of lost replies.

## Option Details

The count/duration/PPS constraints below apply to the plugin packet and mixed
sender modes. Receive-only and TCP-only modes use the rules above.

### `--device`, `-d` (Required)

Specifies the network interface to send packets through.

```shell
sudo xdperf run --device eth0 --count 1000
```

### `--count`, `-c` / `--duration`, `-t`

Specify a frame limit or duration; explicit `--count` and `--duration` cannot be combined.
Finite TCP-only sets can omit both; sets containing packets require one.

**`--count`**: Total TX worker frame limit (mixed TCP may finish earlier). Supports suffixes:
- `k` = 1,000 (e.g., `100k` = 100,000)
- `m` = 1,000,000 (e.g., `1m` = 1,000,000)
- `g` = 1,000,000,000 (e.g., `2g` = 2,000,000,000)

Suffixes are case-insensitive.

**Note**: When `--infinite` is set, `--count` specifies the number of packet pools (packet templates) instead of total packets to send.

For finite packet mode, the total is preserved across workers and, in TCP and mixed runs with `--pps`, across PPS batches, including any remainder in the final batch.
In a packet-only run (no TCP flows), SIGINT or SIGTERM stops the run at once, before the budget is exhausted; the final statistics and the summary then show the packets actually sent.
In such a run, other signals that interrupt a BPF run do not change the count: XDPerf reads how many packets were sent and continues with the rest.
Each such interruption pauses the worker while it enters the next run (up to tens of milliseconds on veth).
The count is exact as long as no iteration aborts (`XDP_ABORTED`): an interrupted call sends its aborted iterations again, while a call that completes counts them as spent.
Mixed TCP enforces the frame budget in BPF, including batch retries. Duration/signal drain and abort can send closing frames outside the budget (see above).

```shell
# Send 100,000 packets
sudo xdperf run --device eth0 --count 100k

# Send 1 million packets
sudo xdperf run --device eth0 --count 1m

# Infinite mode: 10k packet pools, send continuously until Ctrl-C
sudo xdperf run --device eth0 --count 10k --infinite
```

**`--duration`**: Duration to send packets. Uses Go duration format (e.g., `10s`, `1m`, `500ms`).

**Note**: `--duration` requires `--pps` when the set contains packet variants.
TCP-only duration works without PPS.
When PPS is supplied, the CLI still derives count from duration and PPS; non-repeating mixed mode enforces that frame limit, while mixed sets with repeating TCP `connections` use the derived count only to size the packet Diff pool and stop on `--duration`.

In packet mode, the send budget is `floor(PPS × duration in seconds)` packets.
This budget is preserved when it is split across workers and batches.
A budget of zero packets or one exceeding the uint64 range is rejected.

```shell
# Send packets at 100k pps for 10 seconds
sudo xdperf run --device eth0 --duration 10s --pps 100k
```

**Constraint: `--count` and `--duration` cannot be used together.**

```shell
# Error: cannot specify both --count and --duration
sudo xdperf run --device eth0 --count 1000 --duration 10s
```

### `--pps`

Target packets per second. Supports the same suffixes as `--count` (`k`, `m`, `g`).
If not specified, packets are sent at maximum speed.

Packet-only runs space packets evenly: with several workers, each sends every Nth packet of one common schedule.
Workers wait inside the XDP program, so each uses a full CPU even at a low rate; only gaps above 200 ms are spent asleep.
Each worker ends its `bpf_prog_run` call about once a second and enters a new one, so that the kernel's RCU grace periods can complete; the workers do this at different times.
A call ends right after a packet that is followed by a gap of about 0.4 ms or more (0.3 ms must be left when the departure is seen), which covers the renewal (about 0.25 ms). When the schedule has no such gap, the packets due during the renewal leave late (one after another, or with `late_policy: "shift"` the schedule moves).
A worker that is alone in its call (a run with one worker, or the other workers asleep in a long gap) uses a helper thread on a spare CPU for the renewal; without a spare CPU each renewal pauses sending for 10 to 30 ms.
On a kernel with lazy or full preemption, anything else on the host that changes the XDP dispatcher during the run pauses workers: an XDP attach or detach, another XDPerf run starting or ending, or one that enters `bpf_prog_run` repeatedly (`--infinite`). TCP and mixed runs change it only at the start and end, unless they lack `CAP_SYS_ADMIN`.
In a run with two or more workers, a worker that has released nothing for about 20 ms although a packet is due (15 to 25 ms after the packet was due) makes the other workers end their calls at once, which lets the change complete. The packets due meanwhile leave late, in one burst. Each time this happens a warning is logged and `pacing.stall_reactions` in the summary goes up.
For one attach followed by one detach, packets were then 31 to 41 ms late at most, instead of 0.5 to 0.9 s (measured at 1000 pps with 2 to 8 workers on veth, kernel 7.0, with a spare CPU for the helper thread).
The pause is longer when a second change is already queued, when changes follow each other closely, or when no CPU is spare (54 to 71 ms in a test build that did not use the helper thread for this).
Another process that stays in `bpf_prog_run` for long, such as a second scheduled XDPerf run, can extend it to a second or so, because this run cannot end that process's calls. On such kernels only one scheduled run per host is supported.
Do not change XDP programs or start other XDPerf runs beside a scheduled run when its spacing matters, and check `pacing.late_max_ns` afterwards.
A run starts about 100 ms after setup, which leaves time to enter `bpf_prog_run`.
For bursts, Poisson arrivals or other patterns, let the plugin return a schedule; see [Departure times](../plugins/README.md#departure-times).
To check the actual spacing, see the [measurement guide](ja/tx_schedule_measurement.md) (Japanese).
Runs with TCP flow variants still send in batches: there, `--pps` limits TX iterations.

**Note:** Sets containing packets require `--count` or `--duration` with `--pps`.
Finite TCP-only sets may use PPS alone to limit TX iterations.

```shell
# Send at 50,000 packets per second
sudo xdperf run --device eth0 --count 1m --pps 50k

# Maximum speed (no rate limit)
sudo xdperf run --device eth0 --count 1m

# Error: --pps alone is not allowed
sudo xdperf run --device eth0 --pps 100k  # requires --count or --duration
```

### `--parallelism`, `-l`

Number of parallel threads for packet sending. Each thread is pinned to a separate CPU core.

**Constraints:**
- Must be a positive integer
- Cannot exceed the number of available CPU cores
- `--count` must be greater than or equal to `--parallelism`

```shell
# Use 4 parallel threads
sudo xdperf run --device eth0 --count 100k --parallelism 4
```

**Invalid examples:**
```shell
# Error: parallelism exceeds CPU count (on 8-core machine)
sudo xdperf run --device eth0 --count 100k --parallelism 16

# Error: count must be >= parallelism
sudo xdperf run --device eth0 --count 5 --parallelism 10
```

### `--cpu-mode`

Controls which CPU cores the parallel sending threads are pinned to. By default (`auto`), XDPerf detects the NIC's NUMA node and pins worker threads to CPUs on that node, reducing cross-node memory access on multi-socket servers.

For every mode **except an explicit CPU list**, the number of CPUs selected is governed by `--parallelism`.

| Mode | Behavior |
|------|----------|
| `auto` (default) | Pin to the NIC's local NUMA node first; if `--parallelism` exceeds the local CPUs, spill over to other nodes. |
| `local` | Pin **only** to the NIC's local NUMA node. Errors if `--parallelism` exceeds the CPUs on that node. |
| `balanced` | Distribute threads round-robin across all NUMA nodes. |
| `node:<N>` | Pin to CPUs on NUMA node `N` (e.g., `node:1`). Errors if the node does not exist or has too few CPUs. |
| `<cpu list>` | Pin to an explicit set of CPUs in Linux cpulist format (e.g., `0,2,4,6` or `8-15`). The list must not repeat a CPU: `0,0` and `0-2,1` are rejected. **This overrides `--parallelism`** — the thread count becomes the number of CPUs listed. |

**Note:** On single-node (non-NUMA) systems, or when the NIC reports no NUMA affinity (`numa_node` = `-1`), `auto` and `local` fall back to the first `--parallelism` CPUs.

**Finding the NIC's NUMA node:**

```shell
# NUMA node the NIC is attached to (-1 means no affinity / single-node system)
cat /sys/class/net/eth0/device/numa_node

# CPUs belonging to each NUMA node
lscpu | grep NUMA
# or
numactl --hardware
```

**Examples:**

```shell
# Auto (default): pin to the NIC's local node
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite

# Force NIC-local node only (fails fast if the node has fewer than 8 CPUs)
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --cpu-mode local

# Pin to a specific NUMA node
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --cpu-mode node:1

# Explicit CPU list: parallelism is taken from the list (4 threads on CPUs 8,10,12,14)
sudo xdperf run --device eth0 --count 10k --infinite --cpu-mode 8,10,12,14

# Spread evenly across all nodes
sudo xdperf run --device eth0 --count 10k --parallelism 16 --infinite --cpu-mode balanced
```

### `--send`, `-s` / `--recv`, `-r`

Control send and receive modes. By default, `--send` is enabled and `--recv` is disabled.

| Mode | `--send` | `--recv` | Description |
|------|----------|----------|-------------|
| Send only | `true` (default) | `false` (default) | Send packets only |
| Send + Receive | `true` | `true` | Send packets and measure received packets |
| Receive only | `false` | `true` | Server mode - receive and measure incoming traffic |

```shell
# Send only (default)
sudo xdperf run --device eth0 --count 1m

# Send and receive
sudo xdperf run --device eth0 --count 1m --recv

# Receive only (server mode)
sudo xdperf run --device eth0 --send=false --recv
```

### `--swap-resp`, `--swap`

When enabled, swap source and destination in response packets. Useful for echo server scenarios.

```shell
sudo xdperf run --device eth0 --send=false --recv --swap-resp
```

### `--plugin`, `-p`

Plugin name must follow the format `<name>.<language>`.

| Format | Description |
|--------|-------------|
| `simpleudp.tinygo` | TinyGo-based plugin (default, smaller binary) |
| `simpleudp.go` | Standard Go-based plugin |
| `mixed.go` | Go plugin mixing packet and TCP flow variants |
| `vxlan.c` | Freestanding C plugin using the TinyGo-style buffer ABI |

```shell
# Using TinyGo plugin (default)
sudo xdperf run --device eth0 --count 1000 --plugin simpleudp.tinygo

# Using Go plugin
sudo xdperf run --device eth0 --count 1000 --plugin simpleudp.go
```

### `--plugin-language`, `-L`

Explicitly specify the plugin language. If omitted, it is automatically detected from the plugin name suffix.

The host uses the Go adapter for `go` and the buffer ABI for other languages,
including `tinygo` and `c`. An explicit flag is only needed when the name does
not identify the language or when overriding it.

```shell
# Explicit language specification
sudo xdperf run --device eth0 --count 1000 --plugin myplug --plugin-language go
```

### `--plugin-config`, `--cfg`

Pass plugin configuration as a JSON string. The available parameters depend on the plugin.

For plugin-specific configuration options, see [Plugin Development Guide](../plugins/README.md#simpleudp-plugin-configuration).

### `--plugin-config-path`, `--cfgpath`

Load plugin configuration from a JSON file.

```shell
# config.json:
# {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 9999}

sudo xdperf run --device eth0 --count 1m --cfgpath ./config.json
```

**Note:** If both `--plugin-config` and `--plugin-config-path` are specified, `--plugin-config` takes precedence.

### `--summary-json`

Write one JSON object at shutdown with `--summary-json result.json` (or `XDPERF_SUMMARY_JSON=result.json`).
This works for clients, receive servers, and `--tcp-server`.
The file is overwritten; its parent directory must exist.
`-` is a literal filename, with no stdout shorthand.

```shell
sudo xdperf run --device eth0 --count 10k --summary-json result.json
sudo xdperf run --device eth0 --send=false --recv --summary-json receive.json
sudo xdperf run --device eth0 --tcp-server --duration 10s --summary-json tcp-server.json
```

All counter and rate values are JSON numbers with snake_case keys.
`elapsed_seconds` measures the active run through shutdown (including TCP drain, excluding plugin initialization and JSON file writing).
`tx_packets`, `tx_bytes`, `rx_packets`, `rx_bytes`, `diff_errors`, and `checksum_errors` use the existing packet statistics maps.
`tx_pps`, `rx_pps`, `tx_bps`, and `rx_bps` are their averages over `elapsed_seconds`; bps uses bits per second without a 1024 divisor.
The counters have the same scope as the existing statistics: packet TX excludes TCP flow traffic; mixed RX counts outer UDP packets.
TCP wire byte totals are not measured.

For TCP flow clients, `tcp` contains the final TCP counters, including `flows`, `done`, `failed`, `retransmits`, `window_stalls`, and `data_bytes_sent` (payload bytes).
Request/response flows add `rounds_done`, `response_bytes` (bytes received in responses), `response_timeouts`, `short_responses`, and `peer_closed_early`.
A response timeout fails its flow, and a short response or an early close fails the run; either way the run writes the file and then exits non-zero.
`tcp.started` counts connections whose first SYN was built; `tcp.flows` is the number of concurrent slots.
`tcp.target_cps` records the requested connection rate and `tcp.poll_interval_us` the value of `--tcp-poll-interval`; `tcp.port_reuses` counts successful starts on reused ports.
The `tcp.start_dropped_*` counters distinguish late workers, busy owned slots, quarantine waits, the bounded scan limit and service reserved for existing connections.
`tcp.port_exhausted` remains false: repetition waits for the source-port quarantine instead of stopping on exhaustion.
`--tcp-flow-report` works with port reuse and 2D multi-source-IP grids by streaming evicted records through a 16 MiB BPF ringbuf (`tcp.ringbuf_drops` reports any ringbuf overflows, which fail the run after writing the CSV and summary JSON).
`tcp.reason`, `tcp.load_seconds`, `tcp.drain_linger_seconds`, `tcp.started_cps`, `tcp.established_cps`, and `tcp.done_cps` match the final connection-rate log.
CPS uses the load-period snapshot divided by `load_seconds`, excluding establishments and completions during drain.
`mixed` contains the existing dispatch, packet/TCP TX, RX reply, and RX diagnostic counters.
For `--tcp-server`, `tcp_server` contains the final counters, including `accepted`, `closed`, `closed_implicit`, `active`, `bytes` (received payload), `mtu_drops` and `ts_missing`.
Only `--tcp-respond` adds `responses`, `response_bytes`, `resp_too_large`, `resp_retransmits` and `resp_wnd_suppressed`, including zeros.
The top-level packet counters and rates are zero because this mode uses a separate statistics map.
`pacing` is included for packet-only runs with `--pps` or a plugin schedule. `late_mean_ns` and `late_max_ns` compare each packet's release in XDP with its scheduled time; delays in the driver, the NIC and on the wire are not included.
`pacing.late_overflow` is present and true only when the sum of the delays reached its limit (a run far above the rate it can reach); `late_mean_ns` is then a lower bound.
`pacing.stall_reactions` counts how often a stuck worker made the other workers end their calls (see [`--pps`](#--pps)). Above zero, something changed the host's XDP dispatcher during the run or a worker lost its CPU, and packets left late.
It counts these reactions, not pauses, so zero does not prove an undisturbed run: a run with one worker never reacts, and neither does one whose other workers are asleep or have finished. Use `pacing.late_max_ns` to see whether sending paused.
`nic` is included when the packet client uses `--show-nic-stats`, with the same interface-wide counters as its final log.
Sections that do not apply are omitted; zero counters within a section are included.

The file is written after successful completion, including handled SIGINT/SIGTERM or context cancellation.
Failed TCP flows, short responses, early peer closes and streaming flow report drops (`tcp.ringbuf_drops`) still produce a summary before the run exits nonzero.
Initialization errors, worker errors, and final statistics/report errors skip the JSON output and leave any previous file untouched.
SIGKILL and crashes cannot produce a summary.
A JSON statistics read or file write failure returns a nonzero exit status; a file write failure may leave a partial file.

### `--show-nic-stats`

Display NIC-level statistics during execution. Note that these statistics may include other traffic on the same interface.

```shell
sudo xdperf run --device eth0 --count 1m --show-nic-stats
```

### `--debugmode`, `-D`

Set debug output level.

| Level | Description |
|-------|-------------|
| `0` | Debug output disabled (default) |
| `1` or more | Debug logging, and the verifier log when the base programs or the `--tcp-server` responder fail to load. Larger values do the same as `1` |

```shell
sudo xdperf run --device eth0 --count 100 --debugmode 1
```

### `--infinite`

Enable infinite mode. In this mode, packets are sent continuously, at maximum speed or at the times of the plugin's schedule when it returns one, until Ctrl-C (SIGINT) or SIGTERM stops the run at once.
With TCP flow variants (TCP-only or mixed), the first signal starts a drain instead: packet variants, new TCP connections and new TCP data stop, and each open TCP flow is closed with FIN once its outstanding data is acknowledged.
The run then ends by itself 2×RTO after the last flow closes.
If flows are still open after 127 × RTO + 1 s (RTO is the largest `rto_ms`, 200 ms by default, so about 26 s), or a second signal arrives, the open flows are reset with RST and the run ends about 0.5 s later; a third signal ends it at once.
Flows reset this way count as failed, so the run then exits with status 1.

**Constraints:**
- Requires `--send` mode (enabled by default)
- Requires `--count` to specify the packet pool size when packet variants are present; rejected for TCP-only sets
- Cannot be used with `--duration`
- `--pps` is ignored when the plugin sets no schedule; a plugin schedule still applies and paces the run (and rejects `--pps`), but sets with TCP flow variants reject a schedule. TCP variants with `cps` still reject `--pps`
- In TCP/mixed modes, exits early once all finite TCP flows complete; include an unlimited TCP flow (`bytes: "0"`, `rounds: 0`, or `connections: 0`) to run until SIGINT/SIGTERM

```shell
# Infinite mode with 10k packet pool and 4 parallel threads
sudo xdperf run --device eth0 --count 10k --parallelism 4 --infinite

# High-performance infinite mode with batch optimization
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --batch-size 256
```

### `--batch-size`

Tune the syscall batch size for `bpf_prog_run` (applies to infinite and
max-speed modes; packet-only runs with `--pps` or a plugin schedule always use 1,
while TCP and mixed runs keep this value). On veth, when every variant is a TCP flow with a `cps` target,
the default is 8 instead of 256, because a start that falls due during a flush is lost. Higher values reduce syscall overhead but may increase
latency. The kernel rejects values above 256.

| Value | Description |
|-------|-------------|
| `256` | Default except for TCP with `cps` on veth; the kernel maximum, tuned for high throughput |
| `64` | Previous default; up to about 17% fewer pps per core on a 100G NIC |
| `8` | Default for TCP with `cps` on veth; `64` sends large transfers about 15% faster there, but short connections take twice as long |
| `1` | One packet per syscall (lowest latency, much lower pps) |

```shell
# Use a smaller batch to reduce latency
sudo xdperf run --device eth0 --count 1m --batch-size 64

# Combined with infinite mode for maximum throughput
sudo xdperf run --device eth0 --count 10k --infinite --batch-size 256 --parallelism 8
```

### `--otlp-endpoint` / `--otlp-interval` / `--otlp-insecure` / `--otlp-attributes`

Export runtime statistics to an OpenTelemetry Collector over OTLP/gRPC.
Setting `--otlp-endpoint` opts in; without it, no OTel SDK code runs and
behavior is identical to previous versions. Export runs in both send and
receive mode, and the final cumulative values are flushed on shutdown.

Exported metrics (all monotonic cumulative sums; compute rates on the
backend, e.g. with PromQL `rate()`):

| Metric | Unit | Attributes | Source |
|--------|------|------------|--------|
| `xdperf.packets` | `{packet}` | `network.io.direction` = `transmit` / `receive` | XDP TX/RX stats maps |
| `xdperf.bytes` | `By` | `network.io.direction` = `transmit` / `receive` | XDP TX/RX stats maps |
| `xdperf.errors` | `{error}` | `error.type` = `diff` / `checksum` | XDP TX stats map |
| `xdperf.mixed.rx` | `{packet}` | `reason` = `parse_failed`, `port_outside`, `tuple_mismatch`, `neighbor`, `other`, `invalid_tcp` | Mixed RX diagnostics; registered only after mixed mode is selected |
| `xdperf.tcp_server.connections` | `{event}` | `event` = `accepted` / `closed` | Connection accepts and closes |
| `xdperf.tcp_server.errors` | `{error}` | `error.type` = `build_errors` / `mtu_drops` / `ts_missing` / `resp_too_large` / `resp_wnd_suppressed` | Reply build failures (including SYN-ACKs and ACKs), SYNs dropped for insufficient MTU and missing negotiated timestamps. Only `--tcp-respond` adds oversized responses and resends withheld for a small receive window |
| `xdperf.tcp_server.responses` | `{response}` | None | New responses sent with `--tcp-respond` |
| `xdperf.tcp_server.retransmits` | `{segment}` | None | Response segments retransmitted with `--tcp-respond` (`resp_retransmits`) |
| `xdperf.tcp_server.bytes` | `By` | `network.io.direction` = `receive` / `transmit` | Received TCP payload (`bytes`) and, with `--tcp-respond`, response payload (`response_bytes`) |
| `xdperf.nic.packets` | `{packet}` | `network.io.direction` = `transmit` | `/sys/class/net/<dev>/statistics/tx_packets` |
| `xdperf.nic.dropped` | `{packet}` | `network.io.direction` = `transmit` | `/sys/class/net/<dev>/statistics/tx_dropped` |

`xdperf.packets`, `xdperf.bytes`, and `xdperf.errors` read the packet-engine
maps; they do not include the TCP engine’s frames or ACKed bytes.

With `--tcp-server`, XDPerf skips the packet-engine metrics and sums `tcp_srv_stats_map` across CPUs.
Only this mode exports `xdperf.tcp_server.*`. Summing across `event` counts both accepts and closes, so a connection that opens and closes contributes two events.
As in the final JSON summary, `closed` includes `LAST_ACK` and `FIN_WAIT` flows retired by the sweeper (`closed_implicit`).
Retransmissions increment `xdperf.tcp_server.retransmits` and do not add to the response count or transmitted payload bytes.

NIC metrics remain available in all modes and may include other traffic on the same interface (same caveat as
`--show-nic-stats`). Resource attributes include `service.name=xdperf`,
`service.version`, `host.name`, `network.interface.name`, and
`xdperf.mode` (`client` / `server` / `both`), plus anything passed via
`--otlp-attributes`.

An unreachable collector never blocks traffic generation: the exporter dials
lazily, export failures are logged as warnings and retried on the next
interval, and shutdown flush is bounded by a 5s timeout.

```shell
# Export metrics every 10s to a local collector (plaintext gRPC)
sudo xdperf run --device eth0 --count 1m \
  --otlp-endpoint localhost:4317 --otlp-insecure

# Tag a benchmark run for later lookup in Grafana
sudo xdperf run --device eth0 --duration 60s --pps 1m \
  --otlp-endpoint collector.example.com:4317 \
  --otlp-interval 5s --otlp-attributes test.run.id=run42,site=lab1
```

Quick local collector for testing (prints received metrics to its log):

```shell
docker run --rm --network host \
  -v $(pwd)/otelcol.yaml:/etc/otelcol/config.yaml \
  otel/opentelemetry-collector:latest
```

```yaml
# otelcol.yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
```

### Capturing transmitted packets (xdp-ninja)

`xdperf run` transmits via XDP and does not write a pcap itself. Capture the
generated traffic with [xdp-ninja](https://github.com/takehaya/xdp-ninja), an
XDP-time capture tool that attaches non-invasively (no changes to, and no
runtime cost in, XDPerf) and — unlike tcpdump's cBPF — can walk into
encapsulated inner headers such as GTP-U, VXLAN, MPLS and SRv6:

```shell
# While `xdperf run` is sending on eth0, in another terminal:
sudo xdp-ninja -i eth0 -w capture.pcap

# Or pipe straight into tcpdump, filtering on the inner GTP-U headers:
sudo xdp-ninja -i eth0 "eth/ipv4/udp/gtp/ipv4/udp" | tcpdump -n -r -
```

See the [xdp-ninja README](https://github.com/takehaya/xdp-ninja) for the full
DSL filter syntax and capture modes.

## Option Constraints Summary

These are plugin-sender constraints; TCP and responder exceptions are listed
in [TCP and mixed modes](#tcp-and-mixed-modes).

| Constraint | Description |
|------------|-------------|
| `--device` is required | Must specify a valid network interface |
| `--count` or `--duration` | Sets containing packets require one; finite TCP-only sets may omit both; never explicitly combine them |
| `--duration` requires `--pps` | Required for sets containing packets; optional for TCP-only sets |
| `--pps` requires `--count` or `--duration` | Sets containing packets require a run bound |
| `--count` >= `--parallelism` | Total packets must be at least equal to thread count |
| `--parallelism` <= CPU cores | Cannot exceed available CPU cores |
| `--cpu-mode local`/`node:<N>` fits the node | `--parallelism` must not exceed the CPUs on the target NUMA node |
| `--cpu-mode <cpu list>` overrides `--parallelism` | Thread count is taken from the listed CPUs |
| `--cpu-mode <cpu list>` lists each CPU once | A CPU may not appear twice, also not through overlapping ranges (`0-2,1`) |
| Plugin name format | Must be `<name>.<language>` unless `--plugin-language` is specified |
| Plugin schedule excludes `--pps` and `--duration` | The schedule sets the rate; bound the run with `--count` or use `--infinite` |
| `--infinite` and `--count` | Packet-bearing sets require `--count` as the packet pool size; TCP-only sets reject `--count` |
| `--infinite` cannot use `--duration` | Duration is not applicable in infinite mode |

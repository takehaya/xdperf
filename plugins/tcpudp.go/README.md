# UDP and TCP with tcpudp.go

This Go Wasm plugin returns one fixed IPv4/UDP packet variant and one TCP variant containing a single 65,536-byte flow.
The two weights allocate TX iterations; they do not guarantee packet or byte ratios.
The host resolves the TCP route and neighbor independently of the UDP frame's source IP and destination MAC.

## Configuration

Pass these fields as JSON with `--cfg`:

| Field | Default | Meaning |
| --- | --- | --- |
| `src_ip` | `192.168.110.1` | Source IPv4 address for UDP |
| `dst_ip` | `192.168.110.2` | Destination IPv4 address for UDP and TCP |
| `dst_mac` | `02:00:00:00:00:02` | Destination MAC for UDP |
| `udp_port` | `5201` | Destination UDP port; source port is fixed at 53000 |
| `tcp_port` | `5201` | Destination TCP port |
| `packet_weight` | `3` | Positive weight for UDP TX iterations |
| `tcp_weight` | `1` | Positive weight for TCP TX iterations |

UDP carries 32 zero bytes.
TCP sends 65,536 bytes on one connection; edit `TCPFlow.Flows` in `main.go` to change this example.
For configurable TCP flow counts and sizes, see [tcpflow.go](../tcpflow.go/).

## Run

Build from the repository root:

```bash
make build
```

On the peer, start a sink for both protocols on port 5201:

```bash
out/bin/xdperf-sink -proto both -listen 192.0.2.2:5201
```

On the sender, adjust the IP addresses, MAC, and device:

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpudp.go --plugin-path out/bin \
  --duration 10s --pps 2000 --tcp-flow-report flows.csv \
  --cfg '{"src_ip":"192.0.2.1","dst_ip":"192.0.2.2","dst_mac":"02:00:00:00:00:02","packet_weight":3,"tcp_weight":1}'
```

For a veth peer, run the sink as root with `-xdp-pass-dev <peer-veth>`.
The sink counts TCP connections/bytes and received UDP packets/bytes, and prints totals on exit (Ctrl-C).
If `udp_port` differs from `tcp_port`, run a separate `xdperf-sink -proto udp -listen <ip>:<udp_port>` for UDP.
To count UDP replies at the sender, use a UDP echo server and add `--recv`; the sink only counts incoming UDP.
TCP replies are handled regardless of `--recv`.

Without `--infinite`, `--count N` limits the total UDP and TCP frames sent by TX workers, including TCP control frames and retransmissions.
RX replies, idle iterations, and build failures do not consume the budget.
The run ends below N if the TCP flow completes first.
At the frame limit, the sender waits 2×RTO and warns if flows remain unfinished.
A signal during this wait starts a FIN drain. A second signal during drain resets open flows with RST.
These closing frames fall outside the limit.
An unfinished flow alone does not change the exit status. A failed flow causes a nonzero exit.
The single TCP flow here uses no port reuse, so `--tcp-flow-report` writes its row at shutdown.
In runs that reuse ports, dropped streaming records (`tcp.ringbuf_drops`) also cause a nonzero exit.
When duration expires, UDP stops and TCP drains.
Use `--duration` with `--pps` for a timed run, or `--infinite --count N` to use N as the packet pool size.

This plugin supplies both variant types from Wasm.
Standalone `--tcp` has been removed; use `tcpflow.go` for TCP-only traffic.
See the [variant guide](../../docs/en/mixed_variants.md) for SDK details.

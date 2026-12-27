# Mix UDP and TCP flows with mixed.go

This Go Wasm plugin returns DNS-format UDP queries and four TCP flows with different transfer sizes.

```bash
make build
sudo out/bin/xdperf run --device eth0 --plugin mixed.go --plugin-path out/bin \
  --duration 10s --pps 2000 --tcp-flow-report flows.csv \
  --cfg '{"src_ip":"192.0.2.1","dst_ip":"192.0.2.2","dst_mac":"02:00:00:00:00:02"}'
```

The peer needs a TCP sink listening on port 5201.
To count UDP replies too, use `--recv` and a UDP echo server on the peer.
The plugin supplies connection counts and byte targets.

| Setting | Default | Meaning |
| --- | --- | --- |
| `src_ip` / `dst_ip` | `192.168.110.1` / `192.168.110.2` | UDP IPv4 addresses; when tcp_base is omitted, dst_ip is also the TCP destination |
| `dst_mac` | `02:00:00:00:00:02` | UDP frame destination MAC |
| `udp_port` / `tcp_port` | `5353` / `5201` | UDP port and default TCP destination port |
| `small_bytes` / `large_bytes` | `"65536"` / `"67108864"` | Transfer sizes for the first three flows and the last flow, as uint64 decimal strings |
| `packet_weight` / `tcp_weight` | `3` / `1` | Packet and TCP TX iteration weights |
| `window_segs` | 32 | Maximum segments in flight per TCP flow, 1..65535; zero uses the default |
| `mss` | automatic | MSS before TCP data options, 64..65535; zero uses the default |
| `tcp_base` | None | SDK base_packet; data is base64, and length extends through the fixed TCP header |
| `tcp_encapsulation` | None | Fixup tables passed to SDK tcp_flow.encapsulation |
| `syn_options` / `data_options` | None | Fixed TCP options in base64 |
| `timestamps` | `false` | Offer TCP Timestamps and use them after negotiation |
| `payload_pattern` | None | Repeated base64 pattern of at most 256 bytes |
| `flow_variable_params` | None | SDK variant-level variable_params; vary the inner source IP of an explicit tcp_base per flow |
| `connections` | omitted | Total TCP connection attempts across the 4 slots. With `0`, repeat until the frame limit, duration or a signal. Infinite mode requires `--infinite --count N` |
| `cps` | `0` | Target initial TCP connection attempts per second. A positive value requires `connections` and either `--count N` or `--infinite --count N` (N sets the packet pool size in infinite mode) |
| `port_reuse_delay_ms` | `60000` | Quarantine after DONE/FAILED (requires `connections`; 0 = default, explicit values >= `1000`) |

Zero or omitted tuning fields use the defaults above.

With `tcp_base`, the TCP destination comes from its inner header.
Otherwise, the host resolves the route and neighbor for `dst_ip:tcp_port`.
`src_ip` and `dst_mac` configure the UDP packet and do not override TCP route resolution.
The sample UDP packet uses IPv4 only.
For TCP over IPv6, supply an IPv6 `tcp_base` and keep the UDP addresses as IPv4.

Without `--infinite`, `--count N` limits the total UDP and TCP frames sent by TX workers, including TCP control frames and retransmissions.
RX replies, idle iterations, and build failures do not consume the budget.
If all TCP flows finish first, the run ends below N.
At the frame limit, the sender waits 2×RTO and warns if flows remain unfinished.
A signal during this wait starts a FIN drain. A second signal during drain resets open flows with RST.
These closing frames fall outside the limit.
Unfinished flows alone do not change the exit status.
A failed flow or a dropped streaming `--tcp-flow-report` record (`tcp.ringbuf_drops`) causes a nonzero exit.
A duration timeout also starts a FIN drain.
This plugin always includes UDP packets.
Use `--count N` for a frame limit, `--duration D --pps P` for a timed run, or `--infinite --count N` to use N as the packet pool size.
With a positive `cps`, choose one of the two forms that take `--count` because `--pps` is incompatible with `cps`.
Weights do not guarantee actual frame or byte ratios.
See the [mixed traffic guide](../../docs/ja/mixed_variants.md) for SDK JSON, tunnel limits, startup time, and RX diagnostics.

Working examples cover [mixed traffic](../../examples/mixed/test.sh), [TCP templates](../../examples/tcp-template/README.md), [VXLAN](../../examples/tcp-vxlan/README.md), [tunnels](../../examples/tcp-tunnels/README.md), and [payloads](../../examples/tcp-payload/README.md).

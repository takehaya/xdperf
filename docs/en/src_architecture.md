# src/ eBPF/XDP code architecture

This page explains the design and implementation of the eBPF/XDP programs that handle packet processing on the kernel side of XDPerf.

## File layout

```
src/
├── xdp_prog.h      Common definitions (statistics struct, RX map, debug macros)
├── xdp_utils.h     Utilities (MAC/IP swap, swap_resp control)
├── xdp_packet.h    Data structures and BPF map definitions (the heart of the system)
├── xdp_pace.h      Send-time gate (xdp_tx_paced, interval table)
├── xdp_checksum.h  Checksum engine (for full recalculation)
├── xdp_tcp.h       TCP stream mode (xdp_tx_tcp_mixed, shared state machine, flow state map)
├── xdp_mixed.h     Mixed allocation settings, per-CPU groups, tail call map
├── xdp_mixed_rx_stats.h Diagnostics of unmatched reasons and invalid TCP in mixed RX
├── xdp_tcp_template.h Templates and TX builder for mixed TCP
├── xdp_tcp_template_rx.h RX matching and state updates for mixed TCP
├── xdp_tcp_decap.h RX processing that parses TCP inside tunnels
├── xdp_tcp_encap.h Fixes to the lengths and checksums of outer headers
├── xdp_tcp_template_ext.h Extended builder for Timestamps and patterns
├── xdp_tcp_timestamp.h TCP Timestamp state and option handling
├── xdp_tcp_payload.h Checksums and writing of repeating payloads
├── xdp_tcp_server.h XDP TCP responder (xdp_rx_tcp_server, tcp_srv_reply_inner/outer, --tcp-server, LRU_HASH flow table)
└── xdp_prog.c      The XDP programs (TX/RX/checksum)
```

## Design idea: Diff-based packet generation

Instead of copying every packet, XDPerf keeps only a base packet plus diffs. This is memory efficient and easy on the CPU cache.

```
base_packet_map[0] = [Ethernet + IP + UDP + payload ...]  (copied only once)
diff_map[0] = { base_idx=0, diffs=[{offset=36, new=port8080}] }
diff_map[1] = { base_idx=0, diffs=[{offset=36, new=port8081}] }
→ applying the diffs to the base is enough to produce different packets
```

## Header files in detail

### xdp_prog.h (common base)

Defines the statistics struct and the RX statistics map.

```c
struct datarec {
    __u64 packets;          // number of packets
    __u64 bytes;            // number of bytes
    __u64 diff_errors;      // failed diff applications
    __u64 checksum_errors;  // failed checksum computations
};
```

The `DEBUG_PRINT` macro turns `bpf_printk` on or off at compile time.

### xdp_utils.h (swap utilities)

Functions that swap MAC/IP addresses when server mode (`xdp_rx`) sends received packets back. The Go side turns this on or off through `volatile __u32 swap_resp`.

> Packet capture uses the external tool [xdp-ninja](https://github.com/takehaya/xdp-ninja). It attaches to running XDP programs non-intrusively with fentry/fexit, so the XDP programs do not embed a hook (the former `RETURN_ACTION` / `xdpcap_hook` of `xdpcap.h`). Its DSL can also filter on inner headers of encapsulation such as GTP-U.

### xdp_packet.h (data structures and BPF maps, the most important file)

#### Constants

| Constant | Value | Purpose |
|------|-----|------|
| `MAX_PACKET_SIZE` | 2048 | Maximum packet size in bytes |
| `MAX_DIFFS_PER_PACKET` | 8 | Maximum number of diffs per entry |
| `MAX_DIFF_ENTRIES` | 131072 | Maximum number of diff entries per CPU |
| `MAX_CHECKSUM_ENTRIES` | 4 | Maximum number of checksums per base packet |
| `MAX_BASE_PACKETS` | 16 | Maximum number of base packet variants |

These are `volatile` variables, so Go can read them too.

#### Structs

`base_packet` is the base packet itself.
```c
struct base_packet {
    __u16 len;                  // packet length
    __u8 checksum_count;        // number of checksums
    __u8 data[MAX_PACKET_SIZE]; // packet data
};
```

`diff_value` is a single diff value.
```c
struct diff_value {
    __u8 old_value[8];   // value before the change (for the incremental checksum)
    __u8 new_value[8];   // value after the change (written into the packet)
    __u16 offset;        // byte offset in the packet
    __u8 size;           // size: 1, 2, 4, 6, 8
    __u8 affects_csum;   // bit mask: bit i = affects checksum[i] (precomputed by the Go host)
};
```

The Go host computes `affects_csum` by comparing the offset range of the diff with the range each checksum covers. The BPF side can then decide with a single bit test.

`diff_entry` is the set of diffs for one packet.
```c
struct diff_entry {
    struct diff_value diffs[8];  // up to 8 diff slots
    __u16 pkt_len;               // packet length
    __u8 base_idx;               // index of the base packet
    __u8 diff_count;             // number of valid diffs (grows after caching)
    __u8 len_changed;            // whether the length differs from the base
    __u8 csum_cached;            // whether the checksums are cached as diffs
};
```

When `csum_cached=1`, the checksum values are stored in diffs slots, and the checksum computation can be skipped entirely.

`checksum_meta` is the metadata for checksum recalculation.
```c
struct checksum_meta {
    __u16 csum_offset;      // offset of the checksum field
    __u16 header_start;     // start of the header the checksum covers
    __u16 header_len;       // header length (0 = computed from the IP/transport length)
    __u16 ip_header_offset; // offset of the IP header
    __u8 ip_version;        // IP version (4 or 6, cached by the Go host)
    __u8 ip_protocol;       // value of the IPv4 protocol field or the IPv6 next header field (cached by the Go host)
                            // Note: with IPv6 extension headers, this is not necessarily the final transport protocol
};
```

The Go host reads `ip_version` from the first byte of the IP header of the base packet and sets it. `ip_protocol` is the value of the IPv4 protocol field (offset 9) or of the next header field of the fixed IPv6 header (offset 6). With IPv6 extension headers such as SRH, it is the value of an intermediate header and may not match the final transport protocol. This saves the BPF side from loading these values from the packet every time and reduces `bpf_xdp_load_bytes` calls.

`pkt_state` is the per-CPU packet send state.
```c
struct pkt_state {
    __u32 count;         // number of valid diff entries
    __u32 idx;           // current index (round-robin)
    __u32 last_base_idx; // previous base_idx (0xFFFFFFFF = force a copy the first time)
};
```

`last_base_idx` lets XDPerf skip the copy when the base packet has not changed.
In mixed transmission, however, TCP rewrites the same buffer, so `xdp_tx_mixed` sets `last_base_idx = 0xffffffff` right before the tail call to packet, which turns off the copy skipping.

#### BPF maps

All data maps for packet generation in this section are `BPF_MAP_TYPE_PERCPU_ARRAY`, so there is no lock contention between CPUs. This is the basis of the high PPS. Only `xdp_progs` is a `BPF_MAP_TYPE_PROG_ARRAY` (for tail calls).

| Map | Entries | Purpose |
|--------|-----------|------|
| `base_packet_map` | 16 | Base packets |
| `diff_map` | 131072 (can be changed dynamically) | Diff entries |
| `checksum_meta_map` | 64 (16×4) | Checksum metadata |
| `pkt_state_map` | 1 | Per-CPU round-robin state |
| `tx_stats_map` | 1 | TX statistics |
| `tail_call_ctx_map` | 1 | Passes context between tail calls |
| `xdp_progs` | 3 (PROG_ARRAY) | Tail call targets checksum / csum_diff / csum_recalc |

### xdp_checksum.h (checksum engine)

Functions for full recalculation (O(packet length)). They use `bpf_loop` and callbacks to stay within the verifier's instruction limit.

| Function | Purpose |
|------|------|
| `calc_ipv4_header_csum` | IPv4 header checksum (RFC 1071) |
| `calc_transport_csum_ipv4` | TCP/UDP checksum over IPv4 (with pseudo-header) |
| `calc_transport_csum_ipv6` | TCP/UDP/ICMPv6 checksum over IPv6 (SRv6 aware) |

The IPv6 version uses the `final_dst` parameter to put the final destination address of the SRH into the pseudo-header, as RFC 8200/8754 require.

## TCP and mixed transmission

TCP clients use the mixed entry points through plugins such as `tcpflow.go`.
`xdp_tx_tcp` / `xdp_rx_tcp` of the standalone `--tcp` have been removed.
Mixed TX tail-calls from `xdp_tx_mixed` to the packet program `xdp_tx` or to `xdp_tx_tcp_mixed`.
Mixed RX goes from `xdp_rx_mixed` to `xdp_rx_tcp_mixed`, which strips the tunnel and matches on the inner tuple.
Unmatched outer UDP is counted by the existing `xdp_rx` only with --recv.
For sets that use Timestamps or a nonzero payload_pattern, the loader picks the mixed TCP TX/RX entry points with the `_ext` suffix.

TCP flow state lives in `tcp_flow_map`, a shared ARRAY, and a spin lock protects updates between TX and RX.
`tcp_template_map` holds up to 16 templates, one per group. The source IPs and pseudo-header sums that vary per flow are deduplicated within each group and stored in `tcp_src_ip_map`.
`tcp_payload_map` holds the repeating pattern and its partial sums per group.
`mixed_cfg_map` is a shared ARRAY, `mixed_group_map`, `mixed_state_map` and `mixed_rx_stats_map` are PERCPU_ARRAY maps, and `mixed_progs` is a PROG_ARRAY.
These maps are not covered by the statement that all data maps for packet generation are PERCPU.

The base BPF load leaves out the mixed-only programs and `xdp_rx_tcp_server`.
After the plugin selects mixed mode, the four mixed programs are loaded. `xdp_rx_tcp_server` is loaded by `LoadTCPServerProgram` only when `--tcp-server` is given.
The number of outer fixes and whether LCO is used are set from the validated templates, so that the verifier can remove the builder branches that are not needed.
The TX templates do not limit the formats that RX parses.
`pkg/coreelf/mixed_rx.go` adds the diagnostic block for invalid TCP at load time.
For details, see [Mixed variants](design_mixed_variants.md), [TCP templates](design_tcp_flow_template.md) and [Startup time](design_mixed_startup.md).

## xdp_prog.c (the XDP programs)

### Overall program flow

```text
RX → xdp_rx → XDP_TX (swap reply) / XDP_DROP / XDP_PASS (not targeted)

BPF_PROG_RUN → xdp_tx
  get state → get diff → get base → adjust size → copy decision → apply diffs
    ├── csum_cached=1 → update stats → XDP_TX
    └── first checksum computation → xdp_tx_checksum
          ├── len_changed=0 → xdp_tx_csum_diff
          │     incremental checksum → cache_csum_to_diffs → update stats → XDP_TX
          └── len_changed=1 → update_packet_lengths → xdp_tx_csum_recalc
                full checksum → cache_csum_to_diffs → update stats → XDP_TX
```

A Diff that was cached successfully is finished inside `xdp_tx` from the second time on.
Diffs that do not meet the safety conditions for caching, such as inner headers of SRv6/MPLS, are recalculated every time.

### Functions in detail

#### `xdp_pass_dummy` (dummy program)

Only returns XDP_PASS. It must be attached before real packets are sent, so that the NIC driver allocates the TX queue for XDP.

#### `xdp_rx` (RX program)

Parses VLAN/QinQ and detects IPv4/IPv6. With `swap_resp=1`, it swaps MAC/IP and sends the packet back with XDP_TX (server mode). It counts statistics and records them in the RX map.

#### `copy_base_packet` (base packet copy)

`__noinline` isolates its verifier state. It copies into the packet buffer in 64-byte chunks, looping up to 32 times. The caller does a tail copy, copying the last 64 bytes again, to cover the remainder.

```c
// 64B chunks × up to 32 iterations = up to 2048B
for (int chunk = 1; chunk <= MAX_COPY_CHUNKS; chunk++) {
    bpf_xdp_store_bytes(ctx, offset, base->data + offset, COPY_CHUNK_SIZE);
}
```

The kernel 6.1 verifier cannot track variable offsets, so a double check of `offset >= MAX_PACKET_SIZE` and `target_len <= offset` proves the bounds.

#### `apply_diff` (apply a diff)

Writes `new_value` at the given offset of the packet buffer with `bpf_xdp_store_bytes`. A switch statement uses a constant literal for each size, because the verifier does not accept a variable size.

#### `capture_old_values` (read the actual buffer values)

Called only when the base packet copy was skipped and `csum_cached=0` (the first time). It reads the actual buffer value at each diff offset with `bpf_xdp_load_bytes` and stores it in the `old_value` field. This lets the incremental checksum use the correct seed values. With `csum_cached=1` it is not needed, because the checksum computation itself is skipped.

#### `ipv6_find_transport` (walk the IPv6 extension headers)

Follows up to 4 levels of Hop-by-Hop Options, Routing Header (including SRH), Fragment Header and Destination Options to find the transport layer (UDP/TCP/ICMPv6).

When it finds an SRH with Segments Left > 0, it takes segment[0], the final destination. As RFC 8754 specifies, this address is used in the checksum pseudo-header.

It also recognizes IPPROTO_ETHERNET (143), IPPROTO_IPIP (4) and IPPROTO_IPV6 (41) as terminal protocols, which supports SRv6 L2VPN/L3VPN.

#### `xdp_tx` (main TX program)

The central function that controls all of packet generation. Its steps:

**1-3. Map lookups**
```
pkt_state_map → get idx → diff_map[idx] → get base_idx → base_packet_map[base_idx]
```

**4-5. Size adjustment and copy decision**

After adjusting the packet size with `bpf_xdp_adjust_tail`, it decides whether a copy is needed:

```c
if (target_len <= COPY_CHUNK_SIZE) {
    need_copy = true;   // 64B or less: one helper call does the copy, so always copy
} else {
    need_copy = (base_idx != state->last_base_idx) || (cur_len != target_len);
    state->last_base_idx = base_idx;
}
```

- The base changed or the packet length changed → copy
- Same base and same length → skip the copy (XDP TX recycles the packet, so the buffer contents remain)
- 64B or less → always copy (the overhead of skipping exceeds the savings)

**6. Applying the diffs, and reading old_value when the copy is skipped**

Only when the copy was skipped and `csum_cached=0` (the first time), `capture_old_values` reads the actual buffer values into old_value. This is required for a correct incremental checksum, because the buffer still holds the previous new_value. With `csum_cached=1` it is not needed, because the checksum computation itself is skipped.

**7. Checksum cache check**

```c
if (diff->csum_cached) {
    // the checksum values are in diffs, and apply_diff has already written them
    update_stats_and_index(...);
    return XDP_TX;  // return directly without a tail call
}
```

With `csum_cached=1`, the whole tail call chain is skipped. Applying the diffs (step 6) has already written the checksum values too, so no further computation is needed. From the second time on, a packet is therefore handled by `xdp_tx` alone.

**8. First time only: tail call**

Only when `csum_cached=0` (the first time), it stores the context in `tail_call_ctx_map` and tail-calls `xdp_tx_checksum`.

#### `cache_one_diff` (helper that writes the cache)

Writes a value into the given slot of a diff_entry. A switch statement expands it into constant indices, and `__noinline` prevents the compiler from optimizing it, for example by turning the switch into variable arithmetic. This is required because the kernel 6.1 verifier rejects map value access with a variable index.

#### `cache_csum_to_diffs` (cache the checksum results)

Called after the checksum computation finishes, it appends the results to the diff_entry. The processing branches on `len_changed`.

**With `len_changed=0` (fixed-length packets)**

Only the checksum values are cached.

```
before cache: diffs=[{port change}],                    diff_count=1, csum_cached=0
after cache:  diffs=[{port}, {ipv4_csum}, {udp_csum}], diff_count=3, csum_cached=1
```

**With `len_changed=1` (variable-length packets such as IMIX)**

Both the length field values and the checksum values are cached. The offsets of the length fields are derived from `checksum_meta`:
- IPv4: `ip_header_offset + 2` (tot_len)
- IPv6: `ip_header_offset + 4` (payload_len)
- UDP: `header_start + 4` (UDP length)

```
before cache: diffs=[{port change}],        diff_count=1, csum_cached=0
after cache:  diffs=[{port}, {ip_tot_len}, {udp_len}, {ipv4_csum}, {udp_csum}],
              diff_count=5, csum_cached=1
```

**Safety guards for nested packets**

The length fields of inner packets encapsulated in SRv6/MPLS cannot be enumerated from `checksum_meta` alone. Under the following conditions, caching is skipped safely and the packet falls back to full computation every time:

1. MPLS packet: the EtherType is MPLS → return at once
2. Encapsulation such as SRv6: `checksum_meta.ip_header_offset` does not match the L3 offset found by the Ethernet/VLAN parse → return
3. Not enough slots: `diff_count + number of length diffs + number of checksums > 8` → return
4. Errors along the way: a map lookup or a packet read fails → return (without setting `csum_cached`)

**Deduplication**

When the IPv4 header checksum and the UDP checksum have the same `ip_header_offset`, the IP tot_len offset appears twice. A small array of up to 8 entries tracks the offsets already seen, and caching is skipped for a repeated offset.

**When `csum_cached=1` is set**

Only when all checksum values were stored successfully. A partial cache, with only some of the checksums stored, would produce invalid packets, so it works all or nothing.

#### `update_stats_and_index` (update statistics and advance the index)

Updates the round-robin index with `(idx + 1) % count` and records TX statistics (packets, bytes, errors). Both the checksum programs and `xdp_tx` on the cached path call it.

#### `xdp_tx_checksum` (checksum processing on the `len_changed` path)

`xdp_tx` reaches it by tail call, only the first time; with `csum_cached=1` the tail call is skipped. With `len_changed=0`, it tail-calls `xdp_tx_csum_diff` at once.

With `len_changed=1`:
1. `update_packet_lengths` parses VLAN/QinQ/MPLS and updates the IPv4 total_len, the IPv6 payload_len and the UDP length. It also updates the inner packet lengths of SRv6 L2VPN/L3VPN.
2. It passes the error count of the length update on through `tail_call_ctx_map` and tail-calls `xdp_tx_csum_recalc`.

#### Full recalculation in `xdp_tx_csum_recalc`

Called after the length update for `len_changed=1`.
`recalc_checksum` fully recalculates each checksum, and `cache_csum_to_diffs` caches the length field values and checksum values in the Diff when the conditions allow it.
If caching succeeds, this entry point is not called again for the same Diff.
The length update and the recalculation are split into separate programs to stay within the verifier's limit on verified instructions.

#### `recalc_checksum` (full checksum recalculation)

Branches on the `ip_version` cached in `checksum_meta`:

- IPv4 header checksum: `calc_ipv4_header_csum` (no pseudo-header)
- IPv4 transport: `calc_transport_csum_ipv4` (with pseudo-header), or `calc_ipv4_header_csum` for ICMP
- IPv6 transport: `calc_transport_csum_ipv6` after `ipv6_find_transport` walks the extension headers

#### `xdp_tx_csum_diff` (incremental checksum)

Used when `len_changed=0`. `bpf_csum_diff` computes only the difference between the old and new values, and the result is added to the existing checksum.

```c
// bpf_loop runs the callback for each diff
bpf_loop(diff_count, csum_diff_loop_callback, &loop_ctx, 0);
```

**Fast check with the `affects_csum` bit mask**
```c
if (!(dv->affects_csum & (1 << csum_idx)))
    return csum;  // this diff does not affect this checksum → skip
```

Because the Go host precomputes the bit mask, there is no need to load the IP version or protocol from the packet.

#### `apply_single_csum_diff` (checksum difference of a single diff)

Pads according to whether the offset is odd or even and calls `bpf_csum_diff`. Checksums in network byte order (big endian) are computed on 16-bit word boundaries, so the bytes must be placed according to their position.

## Verifier workaround patterns

Design patterns that deal with the constraints of the kernel 6.1 BPF verifier appear throughout the code.

| Technique | Reason | Where it is used |
|------|------|---------|
| `__noinline` | Isolates a function from the verifier state space | `copy_base_packet`, `apply_diff`, `recalc_checksum` and others |
| Constant indices in a switch statement | Works around the verifier rejecting map value access at a variable offset | `csum_diff_loop_callback`, `cache_one_diff` |
| `bpf_loop` + callback | Avoids state explosion in bounded loops | Diff iteration in the checksum computation |
| Splitting with tail calls | Avoids the limit of 1M instructions per program | `xdp_tx` → `xdp_tx_checksum` → `xdp_tx_csum_diff` |
| Double bounds check | Works around incomplete pruning of `umin > umax` states | offset check in `copy_base_packet` |
| Tail copy in the caller | Avoids losing map_value type tracking at the `__noinline` boundary | tail_off computation in `xdp_tx` |

## Layers of performance optimization

1. All data maps for packet generation are PERCPU, so there are no locks between CPUs. The shared ARRAY and spin lock for TCP flows are a separate case
2. Diff-based generation: no full packet copy is needed, and only the changed bytes are written
3. Conditional copy skipping: with the same base and the same length, `copy_base_packet` is skipped
4. Checksum cache: after the first computation the checksums are cached as diffs, and from the second time on the packet goes directly to XDP_TX without a tail call. Works for both fixed length and IMIX (variable length)
5. Length field cache: with `len_changed`, the IP/UDP length field values written by `update_packet_lengths` are cached as diffs too. From the second time on, `update_packet_lengths` itself is skipped (nested packets fall back safely)
6. affects_csum bit mask: deciding whether a checksum is affected becomes a bit test instead of a packet read
7. checksum_meta cache: the Go host stores the IP version/protocol in advance, which reduces packet reads
8. No capture hook: the XDP programs have no branch for capture at all. Observation is done externally by xdp-ninja with fentry/fexit

## Performance results (Intel ICE NIC, 50 cores, batch-size=64)

| Workload | Before optimization | After optimization | Improvement |
|-------------|---------|---------|------|
| Fixed length 64B | 107 Mpps / 87 Gbps | 190 Mpps / 154 Gbps | +78% |
| IMIX (mixed 64-1500B) | 24 Mpps / 22 Gbps | 147 Mpps / 258 Gbps | +520% |

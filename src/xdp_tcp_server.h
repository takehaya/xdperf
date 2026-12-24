#ifndef XDP_TCP_SERVER_H
#define XDP_TCP_SERVER_H

// XDP TCP responder (--tcp-server): the TCP counterpart of the UDP echo
// receiver. xdp_rx_tcp_server is attached to the device and answers every
// segment addressed to a configured listen port from XDP: SYN -> SYN-ACK,
// data -> ACK (payload discarded), FIN -> FIN+ACK, RST -> drop the flow. It
// never hands an experiment packet to the kernel and never sends data itself.
//
// There is no timer: SYN-ACK and FIN+ACK are retransmitted only when the
// peer retransmits its SYN / FIN (reactive, like dperf's server side). Flow
// state lives in an LRU hash keyed by (peer address, peer port, local
// address, local port); stale entries are evicted by the LRU or recycled by a
// new SYN from the same peer. Concurrent packets for the same flow across
// multiple RX queues are serialized by a non-blocking per-flow atomic trylock
// (busy): a colliding packet is dropped (busy_drops++) rather than spinning in
// NAPI, letting TCP retransmission recover cleanly. See docs/ja/design_xdp_tcp.md
// section 12.

#include <linux/errno.h>
#include "xdp_tcp.h"

#define TCP_SRV_DEFAULT_MAX_FLOWS 262144
#define TCP_TS_OPT_LEN 12                        // NOP(2) + TS(10)
#define TCP_SRV_PAWS_IDLE_NS 2073600000000000ULL // 24 days (RFC 7323 5.5)

enum tcp_srv_state {
    TS_SYN_RCVD = 1, // SYN-ACK sent, waiting for the third ACK
    TS_ESTABLISHED,
    TS_LAST_ACK, // peer FIN received, our FIN+ACK sent, waiting for its ACK
};

struct tcp_srv_key {
    __u32 addr[4];    // peer address, network byte order; IPv4 in addr[0]
    __u32 local[4];   // our address (the listen address may be a wildcard)
    __u16 port;       // peer port, host byte order
    __u16 local_port; // our listen port, host byte order
};
_Static_assert(sizeof(struct tcp_srv_key) == 36, "tcp_srv_key size");

struct tcp_srv_flow {
    __u32 busy; // atomic trylock: 0 = idle, 1 = held (kept 1 on delete)
    __u8 state;
    __u8 wscale_ok; // peer offered window scaling in its SYN
    __u8 ts_ok;     // peer offered RFC 7323 Timestamps in its SYN
    __u8 pad8;
    __u16 unacked_segs; // data segments received since the last ACK we sent
    __u16 pad16;
    __u32 iss;       // our ISN
    __u32 snd_nxt;   // next seq we would send (iss+1, +1 after our FIN)
    __u32 rcv_nxt;   // next expected peer seq (= the ack we send)
    __u32 ts_recent; // most recent peer TSval (RFC 7323 4.3)
    __u32 ts_clock;  // monotonic 1ms clock for our TSval
    __u64 bytes_rcvd;
    __u64 last_ns;
};
_Static_assert(sizeof(struct tcp_srv_flow) == 48, "tcp_srv_flow size");

static __always_inline int tcp_srv_trylock(struct tcp_srv_flow *f)
{
    return __sync_val_compare_and_swap(&f->busy, 0, 1) == 0;
}

static __always_inline void tcp_srv_unlock(struct tcp_srv_flow *f)
{
    // BPF_XCHG provides full barrier semantics on all architectures (including ARM64).
    (void)__sync_lock_test_and_set(&f->busy, 0);
}

static __always_inline __u32 tcp_srv_ts_clock(struct tcp_srv_flow *f, __u64 now)
{
    __u32 clock = (__u32)(now / 1000000ULL);
    if (f) {
        if ((__s32)(clock - f->ts_clock) < 0)
            clock = f->ts_clock;
        f->ts_clock = clock;
    }
    return clock;
}

struct tcp_srv_cfg {
    __u16 vlan_id;
    __u16 mss; // advertised in SYN-ACK
    __u8 vlan_pcp;
    __u8 ip_version;          // 4 or 6
    __u8 ack_every;           // ACK every N in-order data segments (>= 1)
    __u8 any_addr;            // 1 = accept any destination address of the family
    __u32 listen_ip[4];       // network byte order; IPv4 in [0]
    __u32 listen_ports[2048]; // 65536-bit bitmap of listening TCP ports (host order)
};

struct tcp_srv_stats {
    __u64 syn_rcvd;
    __u64 synack_sent;
    __u64 accepted;
    __u64 data_segs;
    __u64 bytes_rcvd;
    __u64 acks_sent;
    __u64 dup_acks_sent; // ACKs sent for duplicate or out-of-order segments
    __u64 out_of_order;
    __u64 fin_rcvd;
    __u64 fin_sent;
    __u64 closed;
    __u64 rst_rcvd;
    __u64 recycled;
    __u64 table_full;
    __u64 stray;      // segments without a flow entry: answered with RST
    __u64 unexpected; // non-ACK, bad ACK in SYN_RCVD, ACK beyond snd_nxt, or missing negotiated TSopt
    __u64 build_errors;
    __u64 rst_sent;
    __u64 reset_est;      // RSTs that removed an established (or closing) flow
    __u64 recycled_est;   // new SYNs that replaced an established (or closing) flow
    __u64 bad_len;        // IP / TCP lengths or options inconsistent with the frame: dropped
    __u64 challenge_acks; // ACKs sent for a SYN on an established flow or an RST off rcv_nxt (RFC 5961)
    __u64 busy_drops;     // packets dropped due to per-flow trylock or BPF_NOEXIST contention
    __u64 paws_drops;     // segments rejected by RFC 7323 PAWS check
};

// Reply parameters passed via per-CPU scratch map to the global helper
// tcp_srv_reply_inplace so the verifier checks reply building once instead
// of once per branch reaching send:.
enum tcp_srv_opt_kind {
    TCP_SRV_OPT_NONE = 0,   // 20B TCP header
    TCP_SRV_OPT_SYN = 1,    // 28B: MSS(4) + NOP/WS(4)
    TCP_SRV_OPT_TS = 2,     // 32B: NOP(2) + TS(10)
    TCP_SRV_OPT_SYN_TS = 3, // 40B: MSS(4) + NOP/WS(4) + NOP(2) + TS(10)
};

struct tcp_srv_reply {
    __u32 seq;
    __u32 ack;
    __u32 tsval;
    __u32 tsecr;
    __u32 l3_off;
    __u16 mss;
    __u16 vlan_id;
    __u8 flags;
    __u8 opt_kind;
    __u8 wscale; // 0xFF = send NOPs instead of WS
    __u8 ip_version;
    __u8 push_vlan;
    __u8 vlan_pcp;
    __u8 opt_ws;     // scratch output from tcp_srv_parse_opts
    __u8 opt_has_ts; // scratch output from tcp_srv_parse_opts
    __u32 opt_tsval; // scratch output from tcp_srv_parse_opts
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, TCP_SRV_DEFAULT_MAX_FLOWS); // resized by Go (--tcp-max-conns, 1 in other modes)
    __type(key, struct tcp_srv_key);
    __type(value, struct tcp_srv_flow);
} tcp_srv_flow_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_srv_cfg);
} tcp_srv_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_srv_stats);
} tcp_srv_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_srv_reply);
} tcp_srv_reply_map SEC(".maps");

// Parse TCP options in [l4_off + 20, l4_off + doff * 4) for Window Scale and
// RFC 7323 Timestamps into tcp_srv_reply_map[0]. Global function so the
// verifier checks the 40-step option loop once instead of per L2/L3 branch.
// Returns 0 on success, -1 on malformed option lengths or duplicate/invalid TSopt.
__noinline int tcp_srv_parse_opts(struct xdp_md *ctx, __u32 l4_off, __u32 doff)
{
    __u32 zero = 0;
    struct tcp_srv_reply *rep = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!rep)
        return -1;
    rep->opt_ws = 0xFF;
    rep->opt_has_ts = 0;
    rep->opt_tsval = 0;
    if (l4_off > TCP_MAX_L4_OFF || doff < 5 || doff > 15)
        return -1;
    __u32 off = l4_off + TCP_HDR_LEN;
    __u32 end = l4_off + doff * 4;
    for (int i = 0; i < 40; i++) {
        if (off >= end)
            return 0;
        __u8 h[2];
        if (bpf_xdp_load_bytes(ctx, off, h, 1) < 0)
            return -1;
        if (h[0] == 0)
            return 0;
        if (h[0] == 1) {
            off++;
            continue;
        }
        if (off + 2 > end || bpf_xdp_load_bytes(ctx, off, h, 2) < 0 || h[1] < 2 || off + h[1] > end)
            return -1;
        if (h[0] == 3 && h[1] == 3) {
            __u8 ws = 0xFF;
            if (bpf_xdp_load_bytes(ctx, off + 2, &ws, 1) < 0)
                return -1;
            if (ws > 14)
                ws = 14;
            rep->opt_ws = ws;
        } else if (h[0] == 8) {
            if (h[1] != 10 || rep->opt_has_ts)
                return -1;
            __u8 ts[4];
            if (bpf_xdp_load_bytes(ctx, off + 2, ts, 4) < 0)
                return -1;
            rep->opt_tsval = ((__u32)ts[0] << 24) | ((__u32)ts[1] << 16) | ((__u32)ts[2] << 8) | ts[3];
            rep->opt_has_ts = 1;
        }
        off += h[1];
    }
    return 0;
}

// Rewrites the frame in place using parameters in tcp_srv_reply_map[0]:
// MACs / IPs / ports swapped, TCP header + constant-size options (20/28/32/40B)
// written, payload removed, IP length / IPv4 header checksum / TCP checksum
// recomputed. Strict order: adjust_tail -> write headers/options -> adjust_head
// (push stripped 802.1Q tag) last. Global function so it is verified once.
__noinline int tcp_srv_reply_inplace(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_reply *r = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!r)
        return -1;

    __u32 l3_off = r->l3_off;
    __u8 ip_version = r->ip_version;
    __u8 opt_kind = r->opt_kind;
    if ((l3_off != 14 && l3_off != 18) || (ip_version != 4 && ip_version != 6) || opt_kind > TCP_SRV_OPT_SYN_TS)
        return -1;

    __u32 opt_len = 0;
    if (opt_kind == TCP_SRV_OPT_SYN)
        opt_len = TCP_SYN_OPT_LEN;
    else if (opt_kind == TCP_SRV_OPT_TS)
        opt_len = TCP_TS_OPT_LEN;
    else if (opt_kind == TCP_SRV_OPT_SYN_TS)
        opt_len = TCP_SYN_OPT_LEN + TCP_TS_OPT_LEN;

    __u32 tcp_len = TCP_HDR_LEN + opt_len;
    __u32 l4_off = l3_off + (ip_version == 4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr));
    __u32 hdr_len = l4_off + tcp_len;

    // Ports first: the frame is truncated below, but the TCP header survives.
    __u8 ports[4];
    if (bpf_xdp_load_bytes(ctx, l4_off, ports, sizeof(ports)) < 0)
        return -1;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u32 cur_len = data_end - data;
    if (cur_len != hdr_len) {
        if (bpf_xdp_adjust_tail(ctx, (int)hdr_len - (int)cur_len) < 0)
            return -1;
        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;
    }

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;
    {
        __u8 tmp[ETH_ALEN];
        __builtin_memcpy(tmp, eth->h_dest, ETH_ALEN);
        __builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
        __builtin_memcpy(eth->h_source, tmp, ETH_ALEN);
    }

    __u64 tsum = IPPROTO_TCP + tcp_len;
    if (ip_version == 4) {
        struct iphdr *iph = data + l3_off;
        if ((void *)(iph + 1) > data_end)
            return -1;
        __be32 t = iph->saddr;
        iph->saddr = iph->daddr;
        iph->daddr = t;
        iph->tot_len = bpf_htons(sizeof(*iph) + tcp_len);
        iph->ttl = 64;
        iph->check = 0;
        __u64 isum = 0;
        __u16 *w = (__u16 *)iph;
#pragma unroll
        for (int i = 0; i < 10; i++)
            isum += bpf_ntohs(w[i]);
        iph->check = bpf_htons(tcp_csum_fold(isum));
#pragma unroll
        for (int i = 6; i < 10; i++) // saddr + daddr
            tsum += bpf_ntohs(w[i]);
    } else {
        struct ipv6hdr *ip6h = data + l3_off;
        if ((void *)(ip6h + 1) > data_end)
            return -1;
        struct in6_addr t = ip6h->saddr;
        ip6h->saddr = ip6h->daddr;
        ip6h->daddr = t;
        ip6h->payload_len = bpf_htons(tcp_len);
        ip6h->hop_limit = 64;
        __u16 *w = (__u16 *)ip6h;
#pragma unroll
        for (int i = 4; i < 20; i++) // saddr + daddr
            tsum += bpf_ntohs(w[i]);
    }

    __u8 th[TCP_HDR_LEN + TCP_SYN_OPT_LEN + TCP_TS_OPT_LEN] = {0};
    th[0] = ports[2]; // source <- received destination
    th[1] = ports[3];
    th[2] = ports[0];
    th[3] = ports[1];
    put_be32(th + 4, r->seq);
    put_be32(th + 8, r->ack);
    th[12] = (__u8)((tcp_len / 4) << 4);
    th[13] = r->flags;
    put_be16(th + 14, 65535);
    if (opt_kind == TCP_SRV_OPT_SYN || opt_kind == TCP_SRV_OPT_SYN_TS) {
        th[20] = 2; // MSS
        th[21] = 4;
        put_be16(th + 22, r->mss);
        if (r->wscale != 0xFF) {
            th[24] = 1; // NOP
            th[25] = 3; // Window scale
            th[26] = 3;
            th[27] = r->wscale;
        } else {
            th[24] = 1;
            th[25] = 1;
            th[26] = 1;
            th[27] = 1;
        }
    }
    if (opt_kind == TCP_SRV_OPT_TS) {
        th[20] = 1; // NOP
        th[21] = 1; // NOP
        th[22] = 8; // Timestamps
        th[23] = 10;
        put_be32(th + 24, r->tsval);
        put_be32(th + 28, r->tsecr);
    } else if (opt_kind == TCP_SRV_OPT_SYN_TS) {
        th[28] = 1; // NOP
        th[29] = 1; // NOP
        th[30] = 8; // Timestamps
        th[31] = 10;
        put_be32(th + 32, r->tsval);
        put_be32(th + 36, r->tsecr);
    }
    SUM16_BUF(tsum, th, sizeof(th)); // unused trailing bytes are zero
    put_be16(th + 16, tcp_csum_fold(tsum));

    long store_err;
    if (opt_kind == TCP_SRV_OPT_SYN_TS)
        store_err = bpf_xdp_store_bytes(ctx, l4_off, th, 40);
    else if (opt_kind == TCP_SRV_OPT_TS)
        store_err = bpf_xdp_store_bytes(ctx, l4_off, th, 32);
    else if (opt_kind == TCP_SRV_OPT_SYN)
        store_err = bpf_xdp_store_bytes(ctx, l4_off, th, 28);
    else
        store_err = bpf_xdp_store_bytes(ctx, l4_off, th, 20);
    if (store_err < 0)
        return -1;

    if (r->push_vlan) {
        // Re-insert the 802.1Q tag the receive path stripped.
        if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct vlan_hdr)) < 0)
            return -1;
        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;
        if (data + sizeof(struct ethhdr) + sizeof(struct vlan_hdr) > data_end)
            return -1;
        __u8 *p = data;
        __u8 macs[2 * ETH_ALEN];
        __builtin_memcpy(macs, p + sizeof(struct vlan_hdr), sizeof(macs));
        __builtin_memcpy(p, macs, sizeof(macs));
        struct vlan_hdr *vh = data + 2 * ETH_ALEN + 2;
        __u16 *tpid = data + 2 * ETH_ALEN;
        *tpid = bpf_htons(ETH_P_8021Q);
        // The original ethertype already sits at offset 16, which is exactly
        // h_vlan_encapsulated_proto of the new tag: only the TCI is written.
        vh->h_vlan_TCI = bpf_htons(((__u16)r->vlan_pcp << 13) | r->vlan_id);
    }
    return 0;
}

SEC("xdp")
int xdp_rx_tcp_server(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_cfg *cfg = bpf_map_lookup_elem(&tcp_srv_cfg_map, &zero);
    struct tcp_srv_stats *st = bpf_map_lookup_elem(&tcp_srv_stats_map, &zero);
    struct tcp_srv_reply *rep = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!cfg || !st || !rep)
        return XDP_PASS;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u16 proto = eth->h_proto;
    __u32 l3_off = sizeof(*eth);
    __u8 tagged = 0;
    if (cfg->vlan_id) {
        if (proto == bpf_htons(ETH_P_8021Q)) {
            struct vlan_hdr *vh = data + l3_off;
            if ((void *)(vh + 1) > data_end)
                return XDP_PASS;
            if ((bpf_ntohs(vh->h_vlan_TCI) & 0x0FFF) != cfg->vlan_id)
                return XDP_PASS;
            proto = vh->h_vlan_encapsulated_proto;
            l3_off += sizeof(*vh);
            tagged = 1;
        } else if (proto == bpf_htons(ETH_P_8021AD)) {
            return XDP_PASS;
        }
        // Untagged while a VLAN is configured: tag stripped by the driver or
        // carried in skb metadata; accept on the L3/L4 match, push it back on
        // the reply via tcp_srv_reply_inplace.
    } else if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
        return XDP_PASS;
    }

    struct tcp_srv_key key = {0};
    __u32 l4_off;
    __u32 payload_len;
    __u32 ip_end; // end of the IP datagram as declared by its header
    if (cfg->ip_version == 4) {
        if (proto != bpf_htons(ETH_P_IP))
            return XDP_PASS;
        struct iphdr *iph = data + l3_off;
        if ((void *)(iph + 1) > data_end)
            return XDP_PASS;
        if (iph->ihl != 5 || iph->protocol != IPPROTO_TCP)
            return XDP_PASS;
        if (!cfg->any_addr && iph->daddr != cfg->listen_ip[0])
            return XDP_PASS;
        // Any fragment, including the first one (MF set, offset 0): no
        // reassembly here, so it is not a complete segment.
        if ((bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
            return XDP_PASS;
        key.addr[0] = iph->saddr;
        key.local[0] = iph->daddr;
        l4_off = l3_off + sizeof(*iph);
        __u32 tot = bpf_ntohs(iph->tot_len);
        ip_end = l3_off + tot;
        payload_len = tot >= sizeof(*iph) ? tot - sizeof(*iph) : 0;
    } else {
        if (proto != bpf_htons(ETH_P_IPV6))
            return XDP_PASS;
        struct ipv6hdr *ip6h = data + l3_off;
        if ((void *)(ip6h + 1) > data_end)
            return XDP_PASS;
        if (ip6h->nexthdr != IPPROTO_TCP)
            return XDP_PASS;
        if (!cfg->any_addr &&
            (ip6h->daddr.in6_u.u6_addr32[0] != cfg->listen_ip[0] || ip6h->daddr.in6_u.u6_addr32[1] != cfg->listen_ip[1] ||
             ip6h->daddr.in6_u.u6_addr32[2] != cfg->listen_ip[2] || ip6h->daddr.in6_u.u6_addr32[3] != cfg->listen_ip[3]))
            return XDP_PASS;
        key.addr[0] = ip6h->saddr.in6_u.u6_addr32[0];
        key.addr[1] = ip6h->saddr.in6_u.u6_addr32[1];
        key.addr[2] = ip6h->saddr.in6_u.u6_addr32[2];
        key.addr[3] = ip6h->saddr.in6_u.u6_addr32[3];
        key.local[0] = ip6h->daddr.in6_u.u6_addr32[0];
        key.local[1] = ip6h->daddr.in6_u.u6_addr32[1];
        key.local[2] = ip6h->daddr.in6_u.u6_addr32[2];
        key.local[3] = ip6h->daddr.in6_u.u6_addr32[3];
        l4_off = l3_off + sizeof(*ip6h);
        payload_len = bpf_ntohs(ip6h->payload_len);
        ip_end = l4_off + payload_len;
    }

    struct tcphdr *th = data + l4_off;
    if ((void *)(th + 1) > data_end)
        return XDP_PASS;
    __u16 dport = bpf_ntohs(th->dest);
    if (!(cfg->listen_ports[(dport >> 5) & 2047] & (1U << (dport & 31))))
        return XDP_PASS;
    key.port = bpf_ntohs(th->source);
    key.local_port = dport;

    // From here on the packet is ours: never XDP_PASS (the kernel has no
    // socket on this port and would answer with RST).
    __u32 seq = bpf_ntohl(th->seq);
    __u32 ack = bpf_ntohl(th->ack_seq);
    __u8 flags = ((__u8 *)th)[13];
    __u32 doff = th->doff;
    __u32 hl = doff * 4;
    // The declared lengths must fit in the frame (trailing Ethernet padding
    // is fine) and leave room for the TCP header; otherwise the segment
    // would be acked for bytes that never arrived.
    if (hl < TCP_HDR_LEN || payload_len < hl || ip_end > (__u32)(data_end - data)) {
        st->bad_len++;
        return XDP_DROP;
    }
    payload_len -= hl;

    __u8 opt_ws = 0xFF;
    __u8 opt_has_ts = 0;
    __u32 opt_tsval = 0;
    if (doff > 5) {
        if (tcp_srv_parse_opts(ctx, l4_off, doff) < 0) {
            st->bad_len++;
            return XDP_DROP;
        }
        opt_ws = rep->opt_ws;
        opt_has_ts = rep->opt_has_ts;
        opt_tsval = rep->opt_tsval;
    }

    __u64 now = bpf_ktime_get_ns();
    struct tcp_srv_flow *f = bpf_map_lookup_elem(&tcp_srv_flow_map, &key);
    if (f && !tcp_srv_trylock(f)) {
        st->busy_drops++;
        return XDP_DROP;
    }

    __u32 r_seq = 0, r_ack = 0, r_tsval = 0, r_tsecr = 0;
    __u8 r_flags = 0, r_syn_opts = 0, r_ts_ok = 0, r_wscale = 0xFF;

    if (flags & TCPF_RST) {
        st->rst_rcvd++;
        if (!f)
            return XDP_DROP;
        // RFC 5961 3.2: only an RST at exactly rcv_nxt removes the flow. A
        // stale RST (an earlier connection on this 4-tuple) or a spoofed one
        // gets a challenge ACK on a synchronized flow (a genuine peer answers
        // with an RST at the right seq) and is ignored in SYN_RCVD.
        // RFC 7323 5.2: RST is never subjected to PAWS.
        if (seq == f->rcv_nxt) {
            __u8 was_est = (f->state != TS_SYN_RCVD);
            long err = bpf_map_delete_elem(&tcp_srv_flow_map, &key);
            if (err == 0 && was_est)
                st->reset_est++;
            else if (err < 0 && err != -ENOENT)
                goto drop; // entry still in map: release lock
            // Leave f->busy = 1 (delete poisoning) until LRU reuse overwrites the slot.
            return XDP_DROP;
        }
        if (f->state == TS_SYN_RCVD)
            goto drop;
        r_seq = f->snd_nxt;
        r_ack = f->rcv_nxt;
        r_flags = TCPF_ACK;
        st->challenge_acks++;
        goto send;
    }

    if ((flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN) {
        st->syn_rcvd++;
        if (f && f->state == TS_ESTABLISHED) {
            // RFC 5961 4.2: a SYN on an established flow is either a delayed
            // duplicate (replacing the flow would break a live transfer) or
            // a peer that restarted on the same port. Answer with a challenge
            // ACK: a restarted peer resets the old flow with an RST at
            // rcv_nxt and retries its SYN; a duplicate is harmless.
            r_seq = f->snd_nxt;
            r_ack = f->rcv_nxt;
            r_flags = TCPF_ACK;
            st->challenge_acks++;
            goto send;
        }
        if (f && f->state == TS_SYN_RCVD && f->rcv_nxt == seq + 1) {
            // Same SYN again: our SYN-ACK was lost, resend the same one. The
            // entry is alive: refresh its age for the control-plane sweeper.
            f->last_ns = now;
            f->ts_ok = opt_has_ts;
            f->ts_recent = opt_has_ts ? opt_tsval : 0;
            r_seq = f->iss;
            r_ack = f->rcv_nxt;
            r_wscale = f->wscale_ok ? 7 : 0xFF;
        } else {
            __u8 wscale_ok = (opt_ws != 0xFF);
            __u8 ts_ok = opt_has_ts;
            __u32 ts_recent = ts_ok ? opt_tsval : 0;
            __u32 ts_clock = (__u32)(now / 1000000ULL);
            __u32 iss = bpf_get_prandom_u32();
            __u32 rcv_nxt = seq + 1;
            if (f) {
                // Fast recycle in place while holding f->busy == 1 (a SYN_RCVD
                // flow with another ISN, or a LAST_ACK flow): avoids a map
                // allocation and keeps updates serialized across CPUs.
                st->recycled++;
                if (f->state != TS_SYN_RCVD)
                    st->recycled_est++;
                f->state = TS_SYN_RCVD;
                f->wscale_ok = wscale_ok;
                f->ts_ok = ts_ok;
                f->unacked_segs = 0;
                f->iss = iss;
                f->snd_nxt = iss + 1;
                f->rcv_nxt = rcv_nxt;
                f->ts_recent = ts_recent;
                f->ts_clock = ts_clock;
                f->bytes_rcvd = 0;
                f->last_ns = now;
            } else {
                struct tcp_srv_flow nf = {0};
                nf.state = TS_SYN_RCVD;
                nf.wscale_ok = wscale_ok;
                nf.ts_ok = ts_ok;
                nf.iss = iss;
                nf.snd_nxt = iss + 1;
                nf.rcv_nxt = rcv_nxt;
                nf.ts_recent = ts_recent;
                nf.ts_clock = ts_clock;
                nf.last_ns = now;
                long err = bpf_map_update_elem(&tcp_srv_flow_map, &key, &nf, BPF_NOEXIST);
                if (err < 0) {
                    if (err == -EEXIST)
                        st->busy_drops++;
                    else
                        st->table_full++;
                    return XDP_DROP;
                }
                r_ts_ok = ts_ok;
                r_tsval = ts_clock;
                r_tsecr = ts_recent;
            }
            r_seq = iss;
            r_ack = rcv_nxt;
            r_wscale = wscale_ok ? 7 : 0xFF;
        }
        r_flags = TCPF_SYN | TCPF_ACK;
        r_syn_opts = 1;
        st->synack_sent++;
        goto send;
    }

    if (!f) {
        // No state for this peer (never seen, swept, or evicted by the LRU).
        // Reset it so a Linux client fails fast instead of hanging (RFC 9293
        // 3.10.7.1): <SEQ=SEG.ACK><CTL=RST> if the segment has an ACK, else
        // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>.
        st->stray++;
        if (flags & TCPF_ACK) {
            r_seq = ack;
            r_flags = TCPF_RST;
        } else {
            r_seq = 0;
            r_ack = seq + payload_len + ((flags & TCPF_FIN) ? 1 : 0);
            r_flags = TCPF_RST | TCPF_ACK;
        }
        st->rst_sent++;
        goto send;
    }
    if (!(flags & TCPF_ACK)) {
        st->unexpected++;
        goto drop;
    }

    __u8 state = f->state;
    if (state == TS_SYN_RCVD && ack != f->snd_nxt) {
        // Not an ACK of our SYN-ACK (RFC 9293 SYN-RECEIVED): reset without
        // modifying flow state or ts_recent.
        st->unexpected++;
        r_seq = ack;
        r_flags = TCPF_RST;
        st->rst_sent++;
        goto send;
    }

    if (f->ts_ok) {
        if (!opt_has_ts) {
            // RFC 7323 3.2: drop non-RST segment missing negotiated TSopt.
            st->unexpected++;
            goto drop;
        }
        if ((__s32)(opt_tsval - f->ts_recent) < 0 && (now <= f->last_ns || now - f->last_ns < TCP_SRV_PAWS_IDLE_NS)) {
            // RFC 7323 5.2: PAWS reject; answer with an ACK of current state.
            st->paws_drops++;
            r_seq = f->snd_nxt;
            r_ack = f->rcv_nxt;
            r_flags = TCPF_ACK;
            st->acks_sent++;
            goto send;
        }
    }

    if (state == TS_SYN_RCVD) {
        // The ACK number proves the peer saw our SYN-ACK; the segment's seq
        // may already be ahead when the handshake ACK and the first data
        // were lost (burst drops), so it is handled as data below (and
        // answered with a duplicate ACK that triggers fast retransmit).
        f->state = TS_ESTABLISHED;
        state = TS_ESTABLISHED;
        st->accepted++;
    }
    if (seq_after(ack, f->snd_nxt)) {
        // Acks something we never sent (RFC 9293 3.10.7.4): answer with our
        // current ACK and drop the segment, data and FIN included.
        st->unexpected++;
        r_seq = f->snd_nxt;
        r_ack = f->rcv_nxt;
        r_flags = TCPF_ACK;
        st->acks_sent++;
        goto send;
    }
    f->last_ns = now;
    // RFC 7323 4.3: update TS.Recent when the segment starts at or before
    // Last.ACK.sent (rcv_nxt when no unacked in-order segments are buffered).
    if (f->ts_ok && !seq_after(seq, f->rcv_nxt) && f->unacked_segs == 0)
        f->ts_recent = opt_tsval;

    __u8 need_ack = 0;
    __u8 fin_in_order = 0;
    __u32 rcv_nxt = f->rcv_nxt;
    if (payload_len > 0) {
        __u32 end = seq + payload_len;
        if (!seq_after(seq, rcv_nxt) && seq_after(end, rcv_nxt)) {
            // Starts at or before rcv_nxt and carries new bytes. A
            // retransmission may be repacketized, so only the part beyond
            // rcv_nxt is new (RFC 9293 3.10.7.4 trimming).
            if (state == TS_ESTABLISHED) {
                __u32 n = end - rcv_nxt;
                __u8 trimmed = (seq != rcv_nxt);
                f->rcv_nxt = end;
                rcv_nxt = end;
                f->bytes_rcvd += n;
                st->bytes_rcvd += n;
                st->data_segs++;
                f->unacked_segs++;
                if (f->unacked_segs >= cfg->ack_every || (flags & (TCPF_PSH | TCPF_FIN)) || trimmed)
                    need_ack = 1;
            } else {
                need_ack = 1; // data after the peer's FIN: just ack
            }
            fin_in_order = 1;
        } else if (!seq_after(end, rcv_nxt)) {
            // Duplicate / already received: ack what we have. A FIN right
            // after the duplicate data is still in order.
            need_ack = 1;
            st->dup_acks_sent++;
            fin_in_order = (end == rcv_nxt);
        } else {
            // Hole before this segment: duplicate ACK triggers the peer's
            // fast retransmit. The segment (and any FIN on it) is discarded.
            st->out_of_order++;
            st->dup_acks_sent++;
            need_ack = 1;
        }
    } else if (seq == rcv_nxt) {
        fin_in_order = 1;
    } else {
        // Empty segment out of sequence: a keepalive probe (seq =
        // rcv_nxt - 1) or a FIN ahead of missing data. Answer with the
        // current rcv_nxt (RFC 9293 3.10.7.4).
        need_ack = 1;
    }

    if (flags & TCPF_FIN) {
        if (state == TS_ESTABLISHED && fin_in_order) {
            f->rcv_nxt += 1;
            f->state = TS_LAST_ACK;
            f->unacked_segs = 0;
            st->fin_rcvd++;
            r_seq = f->snd_nxt;
            f->snd_nxt += 1;
            r_ack = f->rcv_nxt;
            r_flags = TCPF_FIN | TCPF_ACK;
            st->fin_sent++;
            goto send;
        }
        if (state == TS_LAST_ACK) {
            // The peer retransmitted its FIN: our FIN+ACK was lost.
            r_seq = f->snd_nxt - 1;
            r_ack = f->rcv_nxt;
            r_flags = TCPF_FIN | TCPF_ACK;
            st->fin_sent++;
            goto send;
        }
    }

    if (state == TS_LAST_ACK) {
        if (ack == f->snd_nxt) {
            long err = bpf_map_delete_elem(&tcp_srv_flow_map, &key);
            if (err == 0)
                st->closed++;
            else if (err < 0 && err != -ENOENT)
                goto drop; // entry still in map: release lock
            // Leave f->busy = 1 (delete poisoning) until LRU reuse overwrites the slot.
            return XDP_DROP;
        }
        if (ack == f->snd_nxt - 1 && !need_ack) {
            // The peer acks everything but our FIN: our FIN+ACK was lost and
            // the peer (FIN_WAIT_2) probes with an ACK. Resend it.
            r_seq = f->snd_nxt - 1;
            r_ack = f->rcv_nxt;
            r_flags = TCPF_FIN | TCPF_ACK;
            st->fin_sent++;
            goto send;
        }
    }

    if (!need_ack)
        goto drop;
    f->unacked_segs = 0;
    r_seq = f->snd_nxt;
    r_ack = f->rcv_nxt;
    r_flags = TCPF_ACK;
    st->acks_sent++;

send:
    if (f) {
        if (f->ts_ok && !(r_flags & TCPF_RST)) {
            r_ts_ok = 1;
            r_tsval = tcp_srv_ts_clock(f, now);
            r_tsecr = f->ts_recent;
        }
        tcp_srv_unlock(f);
        f = NULL;
    }
    rep->seq = r_seq;
    rep->ack = r_ack;
    rep->tsval = r_tsval;
    rep->tsecr = r_tsecr;
    rep->l3_off = l3_off;
    rep->mss = cfg->mss;
    rep->vlan_id = cfg->vlan_id;
    rep->flags = r_flags;
    if (r_syn_opts)
        rep->opt_kind = r_ts_ok ? TCP_SRV_OPT_SYN_TS : TCP_SRV_OPT_SYN;
    else
        rep->opt_kind = r_ts_ok ? TCP_SRV_OPT_TS : TCP_SRV_OPT_NONE;
    rep->wscale = r_wscale;
    rep->ip_version = cfg->ip_version;
    rep->push_vlan = (cfg->vlan_id && !tagged) ? 1 : 0;
    rep->vlan_pcp = cfg->vlan_pcp;
    if (tcp_srv_reply_inplace(ctx) < 0) {
        st->build_errors++;
        return XDP_DROP;
    }
    return XDP_TX;

drop:
    if (f)
        tcp_srv_unlock(f);
    return XDP_DROP;
}

#endif // XDP_TCP_SERVER_H

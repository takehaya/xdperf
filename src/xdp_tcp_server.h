#ifndef XDP_TCP_SERVER_H
#define XDP_TCP_SERVER_H

// XDP TCP responder (--tcp-server): the TCP counterpart of the UDP echo
// receiver. Once the envelope and inner listen address and port match,
// xdp_rx_tcp_server handles the segment in XDP to avoid a kernel RST.
// SYN -> SYN-ACK, data -> ACK or fixed response, FIN -> FIN+ACK, RST -> drop the flow.
//
// There is no timer: SYN-ACK and FIN+ACK are retransmitted only when the
// peer retransmits its SYN / FIN (reactive, like dperf's server side). Flow
// state lives in an LRU hash keyed by the inner tuple, encapsulation kind
// and ID, outer endpoints and VLANs. Stale entries are evicted by
// the LRU or recycled by a new SYN from the same peer. Concurrent packets for
// the same flow across multiple RX queues are serialized by a non-blocking
// per-flow atomic trylock (busy). A contended RST is handed to the owner
// because it will not be retransmitted. Other collisions count as busy_drops.
// With --tcp-tunnel enabled, symmetric outer envelopes (QinQ, VXLAN, GENEVE,
// GTP-U, GRE v0 with optional key, IPIP/SIT, single-label MPLS) are parsed and rewritten
// in place; asymmetric tunnels (SRv6, GRE with C/R/S, GTP-U ext, multi-MPLS)
// pass to the kernel via XDP_PASS. See docs/ja/design_xdp_tcp.md section 12.

#include <linux/errno.h>
#include <linux/ip6_tunnel.h>
#include "xdp_tcp.h"

#define TCP_SRV_DEFAULT_MAX_FLOWS 262144
#define TCP_TS_OPT_LEN 12                        // NOP(2) + TS(10)
#define TCP_SRV_PAWS_IDLE_NS 2073600000000000ULL // 24 days (RFC 7323 5.5)
#define TCP_SRV_MAX_L3_OFF 216
#define TCP_SRV_MAX_L4_OFF 256
#define TCP_SRV_MAX_UDP_SHIM 160
#define TCP_SRV_MAX_RESP 2048
#define TCP_SRV_DEFAULT_MSS_V4 536  // RFC 9293 3.7.1 default effective send MSS for IPv4
#define TCP_SRV_DEFAULT_MSS_V6 1220 // RFC 9293 3.7.1 default effective send MSS for IPv6

enum tcp_srv_state {
    TS_SYN_RCVD = 1, // SYN-ACK sent, waiting for the third ACK
    TS_ESTABLISHED,
    TS_LAST_ACK,  // peer FIN received, our FIN+ACK sent, waiting for its ACK
    TS_FIN_WAIT,  // our piggybacked FIN sent (--tcp-close-after), waiting for peer FIN+ACK
    TS_TIME_WAIT, // both FINs exchanged and closed counted; echoes final ACK on FIN retransmit
};

enum tcp_srv_encap_kind {
    TCP_SRV_ENCAP_NONE = 0,
    TCP_SRV_ENCAP_VLAN = 1,
    TCP_SRV_ENCAP_MPLS = 2,
    TCP_SRV_ENCAP_IPIP = 3,
    TCP_SRV_ENCAP_GRE = 4,
    TCP_SRV_ENCAP_VXLAN = 5,
    TCP_SRV_ENCAP_GENEVE = 6,
    TCP_SRV_ENCAP_GTPU = 7,
    TCP_SRV_ENCAP_GRE_KEY = 8,
};

struct tcp_srv_key {
    __u32 addr[4];      // inner peer address, network byte order; IPv4 in addr[0]
    __u32 local[4];     // inner local address (listen address may be wildcard)
    __u32 outer_src[4]; // full endpoints distinguish tunnels carrying identical inner tuples
    __u32 outer_dst[4];
    __u32 encap_id;   // VNI / TEID / MPLS label / GRE key
    __u32 vlan_pair;  // outer VID << 12 | inner VID
    __u16 port;       // inner peer port, host byte order
    __u16 local_port; // inner listen port, host byte order
    __u8 encap_kind;
    __u8 outer_ip_ver;
    __u8 outer_vlans; // distinguish a priority tag (VID 0) from an absent tag
    __u8 pad;
};
_Static_assert(sizeof(struct tcp_srv_key) == 80, "tcp_srv_key size");

struct tcp_srv_flow {
    __u64 busy; // 0 = idle, 1 = held, (seq << 32) | 2 = held with pending RST
    __u8 state;
    __u8 wscale_ok;        // peer offered window scaling in its SYN
    __u8 ts_ok;            // peer offered RFC 7323 Timestamps in its SYN
    __u8 fin_sent;         // 1 once our FIN has been assigned seq (snd_nxt - 1)
    __u16 unacked_segs;    // data segments received since the last ACK we sent
    __u16 resp_in_flight;  // 0 or resp_bytes: unacked response at [snd_una, snd_una + resp_in_flight)
    __u32 iss;             // our ISN
    __u32 snd_una;         // oldest unacknowledged sequence we sent
    __u32 snd_nxt;         // next seq we would send
    __u32 rcv_nxt;         // next expected peer seq (= the ack we send)
    __u32 ts_recent;       // most recent peer TSval (RFC 7323 4.3)
    __u32 ts_clock;        // monotonic 1ms clock for our TSval
    __u32 req_bytes;       // request bytes accumulated since last response (< cfg->req_bytes)
    __u32 resps_sent;      // responses emitted on this flow
    __u16 peer_mss;        // peer MSS from SYN (or RFC 9293 536 / 1220 default)
    __u8 peer_wscale;      // peer window scale shift (0..14; 0 when not offered)
    __u8 resp_wnd_blocked; // 1 when unacked response was sent into or withheld from peer window < R
    __u64 bytes_rcvd;
    __u64 last_ns;
};
_Static_assert(sizeof(struct tcp_srv_flow) == 72, "tcp_srv_flow size");

static __always_inline int tcp_srv_trylock(struct tcp_srv_flow *f)
{
    return __sync_val_compare_and_swap(&f->busy, 0, 1) == 0;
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
    __u16 mss;         // advertised in SYN-ACK (clamped dynamically in tunnel mode)
    __u16 mtu;         // device MTU for dynamic tunnel MSS clamping (0 = no extra clamp)
    __u16 resp_bytes;  // single-segment response size R (0 = disabled, 1..2048)
    __u32 req_bytes;   // request bytes Q per response (0 = disabled)
    __u32 close_after; // piggyback FIN on N-th response (0 = keep open)
    __u8 vlan_pcp;
    __u8 ip_version; // inner IP version: 4 or 6
    __u8 ack_every;  // ACK every N in-order data segments (>= 1)
    __u8 any_addr;   // 1 = accept any inner destination address of the family
    __u8 tunnel;     // 1 = accept and reply inside symmetric outer tunnels
    __u8 vlan_ad;    // push 802.1ad instead of 802.1Q when the outer tag was stripped
    __u8 infer_qinq; // a different single VID can be an inner tag only on a stripping device
    __u8 pad;
    __u32 listen_ip[4];       // network byte order; IPv4 in [0]
    __u32 listen_ports[2048]; // 65536-bit bitmap of listening TCP ports (host order)
};

struct tcp_srv_resp {
    __u8 data[TCP_SRV_MAX_RESP + 64];        // +64B padding for constant-size 64B store_bytes chunks
    __u32 csum_prefix[TCP_SRV_MAX_RESP + 1]; // unfolded 16-bit big-endian sum of data[0..len)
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
    __u64 unexpected; // non-ACK, bad ACK in SYN_RCVD, or ACK beyond snd_nxt
    __u64 build_errors;
    __u64 rst_sent;
    __u64 reset_est;           // RSTs that removed an established (or closing) flow
    __u64 recycled_est;        // new SYNs that replaced an established (or closing) flow
    __u64 bad_len;             // IP / TCP lengths or options inconsistent with the frame: dropped
    __u64 challenge_acks;      // ACKs sent for a SYN on an established flow or an RST off rcv_nxt (RFC 5961)
    __u64 busy_drops;          // packets dropped due to per-flow trylock or BPF_NOEXIST contention
    __u64 paws_drops;          // segments rejected by RFC 7323 PAWS check
    __u64 mtu_drops;           // SYNs for which tunnel headers leave less than the minimum MSS
    __u64 ts_missing;          // segments missing a negotiated Timestamps option
    __u64 responses_sent;      // single-segment responses sent (--tcp-respond)
    __u64 bytes_sent;          // response payload bytes sent (--tcp-respond)
    __u64 resp_too_large;      // responses suppressed because R + opts > peer MSS or frame > MTU
    __u64 resp_retransmits;    // retransmissions of an unacknowledged response
    __u64 resp_wnd_suppressed; // response retransmissions withheld because the peer window is too small
    __u64 vlan_mismatch;       // configured VID mismatch passed to the kernel
    __u64 tunnel_unsupported;  // recognized tunnel with unsupported outer headers
};

enum {
    TCP_SRV_GONE_NONE = 0,
    TCP_SRV_GONE_CLOSED = 1,
    TCP_SRV_GONE_RESET_EST = 2,
};

// The reply's fields, copied into tcp_srv_reply_map by tcp_srv_fill_reply,
// staged counter increments, and for TCP_SRV_DELETE which counter a successful
// delete raises. Stored in per-CPU tcp_srv_reply_map so stack usage stays flat
// and decision branches merge in the verifier.
struct tcp_srv_decision {
    __u32 seq;
    __u32 ack;
    __u32 tsval;
    __u32 tsecr;
    __u32 stats;    // staged +1 counter mask
    __u32 rx_bytes; // staged bytes_rcvd delta (paired with TCP_SRV_S_DATA_SEGS)
    __u16 mss;
    __u16 resp_len; // response payload bytes (paired with TCP_SRV_S_RESP_SENT for bytes_sent)
    __u8 flags;
    __u8 syn_opts; // 1 = SYN-ACK options (MSS, window scale)
    __u8 ts_ok;    // 1 = Timestamps option
    __u8 wscale;   // 0xFF = send NOPs instead of WS
    __u8 gone;     // TCP_SRV_GONE_*
    __u8 pad[3];
};

// Reply parameters and parsed tunnel envelope metadata passed via per-CPU
// scratch map to global helpers so the verifier checks each helper once.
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
    __u16 mss;
    __u16 vlan_id;
    __u8 flags;
    __u8 opt_kind;
    __u8 wscale; // 0xFF = send NOPs instead of WS
    __u8 ip_version;
    __u8 push_vlan;
    __u8 vlan_pcp;
    __u8 opt_ws;      // scratch output from tcp_srv_parse_opts
    __u8 opt_has_ts;  // scratch output from tcp_srv_parse_opts
    __u8 opt_has_mss; // scratch output from tcp_srv_parse_opts
    __u8 vlan_ad;
    __u16 opt_mss; // scratch output from tcp_srv_parse_opts
    __u16 opt_pad2;
    __u32 opt_tsval; // scratch output from tcp_srv_parse_opts

    // Parsed envelope metadata (all offsets relative to ctx->data)
    __u32 outer_l3_off;  // offset right after outer Ethernet + outer VLAN(s)
    __u32 outer_udp_off; // 0 if no outer UDP tunnel
    __u32 gtpu_off;      // 0 if not GTP-U
    __u32 mpls_off;      // 0 if not MPLS
    __u32 inner_eth_off; // 0 if no inner Ethernet
    __u32 l3_off;        // inner IP header offset
    __u32 l4_off;        // inner TCP header offset
    __u32 ip_end;        // end of inner IP datagram
    __u32 inner_limit;   // enclosing tunnel or frame end bound for inner IP
    __u32 payload_len;   // inner IP payload length (before subtracting TCP hl)
    __u32 src_ip[4];     // inner peer IP (network byte order)
    __u32 dst_ip[4];     // inner local IP (network byte order)
    __u64 outer_pseudo;  // outer IPv6 saddr+daddr 16-bit sum for LCO
    __u64 inner_pseudo;  // inner IP saddr+daddr 16-bit sum for LCO
    __u32 hdr_len;       // full reply frame length including response payload (before push_vlan)
    __u32 payload_off;   // inner TCP payload offset (l4_off + tcp_hdr_len)
    __u16 reply_tcp_len; // inner TCP segment length (header + options + resp_len)
    __u16 resp_len;      // response payload bytes to write (0..2048)
    __u8 outer_ip_ver;   // 0 (no outer IP), 4, or 6
    __u8 tagged;         // 1 if configured outer vlan_id was present
    __u8 outer_vlans;    // number of outer VLAN tags on the wire (0..2)
    __u8 pad2;
    struct tcp_srv_decision d;
    struct tcp_srv_key key;
    struct tcp_srv_flow new_flow;
    __u8 scratch[64]; // per-CPU header rewrite scratch (keeps BPF stack small)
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

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tcp_srv_resp);
} tcp_srv_resp_map SEC(".maps");

// Load the kind and length of the option at off into h. Returns -1 when the
// load fails, the length is below 2, or the option runs past end.
static __always_inline int tcp_srv_load_opt_hdr(struct xdp_md *ctx, __u32 off, __u32 end, __u8 *h)
{
    if (off + 2 > end || bpf_xdp_load_bytes(ctx, off, h, 2) < 0 || h[1] < 2 || off + h[1] > end)
        return -1;
    return 0;
}

// RFC 7323 2.3: a shift count above 14 is used as 14.
static __always_inline __u8 tcp_srv_clamp_wscale(__u8 ws)
{
    return ws > 14 ? 14 : ws;
}

// A TSopt is valid when its length is 10 and it is the first in the segment.
static __always_inline int tcp_srv_ts_opt_ok(const struct tcp_srv_reply *rep, __u8 len)
{
    return len == 10 && !rep->opt_has_ts;
}

static __always_inline int tcp_srv_parse_one_opt(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u32 off, const __u8 *h)
{
    if (h[0] == 2) {
        if (h[1] == 4) {
            __u8 m[2];
            if (bpf_xdp_load_bytes(ctx, off + 2, m, 2) < 0)
                return -1;
            rep->opt_mss = ((__u16)m[0] << 8) | m[1];
            rep->opt_has_mss = 1;
        }
        return 0;
    }
    if (h[0] == 3 && h[1] == 3) {
        __u8 ws = 0xFF;
        if (bpf_xdp_load_bytes(ctx, off + 2, &ws, 1) < 0)
            return -1;
        rep->opt_ws = tcp_srv_clamp_wscale(ws);
        return 0;
    }
    if (h[0] == 8) {
        if (!tcp_srv_ts_opt_ok(rep, h[1]))
            return -1;
        __u8 ts[4];
        if (bpf_xdp_load_bytes(ctx, off + 2, ts, 4) < 0)
            return -1;
        rep->opt_tsval = ((__u32)ts[0] << 24) | ((__u32)ts[1] << 16) | ((__u32)ts[2] << 8) | ts[3];
        rep->opt_has_ts = 1;
    }
    return 0;
}

// Parse TCP options in [l4_off + 20, l4_off + doff * 4) for MSS, Window Scale
// and RFC 7323 Timestamps into tcp_srv_reply_map[0]. Global function so the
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
    rep->opt_has_mss = 0;
    rep->opt_mss = 0;
    rep->opt_tsval = 0;
    if (l4_off > TCP_SRV_MAX_L4_OFF || doff < 5 || doff > 15)
        return -1;
    __u32 off = l4_off + TCP_HDR_LEN;
    __u32 end = l4_off + doff * 4;
    for (int i = 0; i < 40; i++) {
        if (off >= end)
            return 0;
        __u8 h[2];
        if (bpf_xdp_load_bytes(ctx, off, h, 1) < 0)
            return -1;
        switch (h[0]) {
        case 0:
            return 0;
        case 1:
            off++;
            continue;
        }
        if (tcp_srv_load_opt_hdr(ctx, off, end, h) < 0 || tcp_srv_parse_one_opt(ctx, rep, off, h) < 0)
            return -1;
        off += h[1];
    }
    return 0;
}

// Next header for the stages of tcp_srv_parse_tunnel. TCP_SRV_NEXT_PASS
// means the frame is not one the responder answers.
enum tcp_srv_next {
    TCP_SRV_NEXT_PASS = 0,
    TCP_SRV_NEXT_ETH, // inner Ethernet header at off
    TCP_SRV_NEXT_IP,  // header at off, its EtherType in proto; the inner IP parsers check that it is IP
};

// Parse position of tcp_srv_parse_tunnel. off is the next header and limit
// the end of the innermost enclosing frame, outer IP datagram, UDP datagram or
// GTP-U payload. After the VLAN tags, and when a stage returns
// TCP_SRV_NEXT_IP, proto is the EtherType of the header at off. Past an outer
// IP header or an MPLS label, proto still holds that header's EtherType, so a
// later stage must set it before it returns TCP_SRV_NEXT_IP.
//
// The stages load headers into h, tcp_srv_parse_tunnel's 40-byte buffer, and
// advance c and record the envelope in rep as they go. A stage that passes
// the frame may leave both half written; tcp_srv_parse_tunnel then returns 0,
// and its caller reads neither.
struct tcp_srv_cursor {
    __u32 off;
    __u32 limit;
    __u16 proto;
    __u8 vlans; // outer VLAN tags on the wire (0..2)
};

// tcp_srv_reply_map[0] is per-CPU scratch: a field that only some envelopes
// set must be cleared here, or tcp_srv_reply_outer applies it to the next
// frame.
static __always_inline void tcp_srv_reset_envelope(struct tcp_srv_reply *rep)
{
    rep->outer_l3_off = 0;
    rep->outer_udp_off = 0;
    rep->gtpu_off = 0;
    rep->mpls_off = 0;
    rep->inner_eth_off = 0;
    rep->l3_off = 0;
    rep->l4_off = 0;
    rep->ip_end = 0;
    rep->inner_limit = 0;
    rep->payload_len = 0;
    rep->outer_ip_ver = 0;
    rep->tagged = 0;
    rep->outer_vlans = 0;
}

// Load the VLAN tag at c->off, store its VID in *vid and step past it to the
// EtherType it carries. Returns 0 when the tag does not fit.
static __always_inline int tcp_srv_skip_vlan(struct xdp_md *ctx, __u8 *h, struct tcp_srv_cursor *c, __u16 *vid)
{
    if (c->off + 4 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 4) < 0)
        return 0;
    *vid = (((__u16)h[0] << 8) | h[1]) & 0x0FFF;
    c->proto = ((__u16)h[2] << 8) | h[3];
    c->off += 4;
    return 1;
}

static __always_inline int tcp_srv_is_vlan(__u16 proto)
{
    return proto == ETH_P_8021Q || proto == ETH_P_8021AD;
}

// Count before the listen check because an unsupported envelope may hide
// the TCP header. Only rejected frames need another per-CPU map lookup.
static __always_inline int tcp_srv_pass_mismatch(void)
{
    __u32 zero = 0;
    struct tcp_srv_stats *st = bpf_map_lookup_elem(&tcp_srv_stats_map, &zero);
    if (st)
        st->vlan_mismatch++;
    return 0;
}

// Keep offsets relative to the received bytes, but key flows and charge MTU
// for both tags even when the driver stripped the configured outer tag.
static __always_inline int tcp_srv_parse_cfg_vlans(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                                   __u8 *h, struct tcp_srv_cursor *c, __u16 *outer_vid, __u16 *inner_vid)
{
    *outer_vid = cfg->vlan_id;
    c->vlans = 1;
    if (!tcp_srv_is_vlan(c->proto))
        return 1;
    __u16 first_proto = c->proto;
    __u16 first;
    if (!tcp_srv_skip_vlan(ctx, h, c, &first))
        return 0;
    if (first != cfg->vlan_id) {
        // As with two visible tags, only a C-tag can be the inner tag.
        if (!cfg->infer_qinq || first_proto != ETH_P_8021Q || tcp_srv_is_vlan(c->proto))
            return tcp_srv_pass_mismatch();
        *inner_vid = first;
        c->vlans = 2;
        return 1;
    }
    rep->tagged = 1;
    if (c->proto == ETH_P_8021Q) {
        if (!tcp_srv_skip_vlan(ctx, h, c, inner_vid))
            return 0;
        c->vlans = 2;
    }
    return 1;
}

// Outer VLAN tags without --tcp-vlan-id: up to two tags of either type.
// Returns 0 when a tag is cut short.
static __always_inline int tcp_srv_parse_any_vlans(struct xdp_md *ctx, __u8 *h, struct tcp_srv_cursor *c, __u16 *outer_vid,
                                                   __u16 *inner_vid)
{
    if (!tcp_srv_is_vlan(c->proto))
        return 1;
    if (!tcp_srv_skip_vlan(ctx, h, c, outer_vid))
        return 0;
    c->vlans = 1;
    if (tcp_srv_is_vlan(c->proto)) {
        if (!tcp_srv_skip_vlan(ctx, h, c, inner_vid))
            return 0;
        c->vlans = 2;
    }
    return 1;
}

// Step past the outer VLAN tags and record them in rep and c. Returns 0 when
// the frame is passed, which includes a tag left after the accepted ones.
static __always_inline int tcp_srv_parse_vlans(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                               __u8 *h, struct tcp_srv_cursor *c)
{
    __u16 outer_vid = 0;
    __u16 inner_vid = 0;
    int ok;
    if (cfg->vlan_id)
        ok = tcp_srv_parse_cfg_vlans(ctx, cfg, rep, h, c, &outer_vid, &inner_vid);
    else
        ok = tcp_srv_parse_any_vlans(ctx, h, c, &outer_vid, &inner_vid);
    if (!ok || tcp_srv_is_vlan(c->proto))
        return 0;

    rep->outer_l3_off = c->off;
    rep->outer_vlans = c->vlans;
    rep->key.outer_vlans = c->vlans;
    rep->key.vlan_pair = ((__u32)outer_vid << 12) | inner_vid;
    return 1;
}

// Take c->proto from the version of the IP header at c->off, for envelopes
// without a next-protocol field (MPLS, GTP-U). Returns TCP_SRV_NEXT_IP, or
// TCP_SRV_NEXT_PASS when no byte is left or the version is not 4 or 6.
static __always_inline enum tcp_srv_next tcp_srv_peek_ip_version(struct xdp_md *ctx, __u8 *h, struct tcp_srv_cursor *c)
{
    if (c->off >= c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 1) < 0)
        return TCP_SRV_NEXT_PASS;
    __u8 ver = h[0] >> 4;
    if (ver == 4)
        c->proto = ETH_P_IP;
    else if (ver == 6)
        c->proto = ETH_P_IPV6;
    else
        return TCP_SRV_NEXT_PASS;
    return TCP_SRV_NEXT_IP;
}

// Next header for an envelope's EtherType field: transparent Ethernet
// bridging carries an inner Ethernet frame, IPv4 and IPv6 an inner IP header.
static __always_inline enum tcp_srv_next tcp_srv_encap_next(__u16 proto)
{
    if (proto == 0x6558)
        return TCP_SRV_NEXT_ETH;
    if (proto == ETH_P_IP || proto == ETH_P_IPV6)
        return TCP_SRV_NEXT_IP;
    return TCP_SRV_NEXT_PASS;
}

static __always_inline enum tcp_srv_next tcp_srv_parse_mpls(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                            struct tcp_srv_cursor *c)
{
    if (c->off + 4 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 4) < 0)
        return TCP_SRV_NEXT_PASS;
    if (!(h[2] & 1)) // multi-label MPLS is asymmetric/unsupported: XDP_PASS
        return TCP_SRV_NEXT_PASS;
    __u32 label = ((__u32)h[0] << 12) | ((__u32)h[1] << 4) | (h[2] >> 4);
    rep->mpls_off = c->off;
    rep->key.encap_kind = TCP_SRV_ENCAP_MPLS;
    rep->key.encap_id = label;
    c->off += 4;
    return tcp_srv_peek_ip_version(ctx, h, c);
}

static __always_inline int tcp_srv_ip_tunnel(__u8 proto)
{
    return proto == IPPROTO_GRE || proto == IPPROTO_IPIP || proto == IPPROTO_IPV6;
}

static __always_inline int tcp_srv_pass_unsupported(void)
{
    __u32 zero = 0;
    struct tcp_srv_stats *st = bpf_map_lookup_elem(&tcp_srv_stats_map, &zero);
    if (st)
        st->tunnel_unsupported++;
    return 0;
}

// A protocol number identifies GRE and IP-in-IP. For UDP we also need
// the destination port, which is unavailable in non-initial fragments.
static __always_inline int tcp_srv_pass_outer(struct xdp_md *ctx, __u8 next, __u32 off, __u32 limit)
{
    if (tcp_srv_ip_tunnel(next))
        return tcp_srv_pass_unsupported();
    __be16 port;
    if (next != IPPROTO_UDP || off + 4 > limit || bpf_xdp_load_bytes(ctx, off + 2, &port, 2) < 0)
        return 0;
    if (port == bpf_htons(4789) || port == bpf_htons(6081) || port == bpf_htons(2152))
        return tcp_srv_pass_unsupported();
    return 0;
}

// Only Linux's single 8-byte encap-limit option with padding is symmetric.
// Leave it in place so the reply length includes it and the limit is echoed.
static __always_inline int tcp_srv_encap_limit(const __u8 *h)
{
    return tcp_srv_ip_tunnel(h[0]) && h[1] == 0 && h[2] == IPV6_TLV_TNL_ENCAP_LIMIT && h[3] == 1 &&
           ((h[5] == IPV6_TLV_PADN && h[6] == 1) || (!h[5] && !h[6])) && !h[7];
}

static __always_inline int tcp_srv_ip6_ext(__u8 proto)
{
    return proto == IPPROTO_DSTOPTS || proto == IPPROTO_HOPOPTS || proto == IPPROTO_ROUTING || proto == IPPROTO_FRAGMENT ||
           proto == IPPROTO_AH;
}

// Look through short extension chains only to diagnose a pass. Never
// dispatch the payload of an unsupported header to the TCP responder.
static __always_inline int tcp_srv_outer_ip6_ext(struct xdp_md *ctx, __u8 *h, struct tcp_srv_cursor *c, __u8 *next)
{
    __u8 proto = *next;
    __u32 off = c->off;
#pragma clang loop unroll(disable)
    for (int i = 0; i < 4; i++) {
        if (off + 8 > c->limit || bpf_xdp_load_bytes(ctx, off, h, 8) < 0)
            return 0;
        if (i == 0 && proto == IPPROTO_DSTOPTS && tcp_srv_encap_limit(h)) {
            c->off += 8;
            *next = h[0];
            return 1;
        }
        if (proto == IPPROTO_FRAGMENT) {
            if (h[2] || (h[3] & 0xf8))
                return tcp_srv_pass_outer(ctx, h[0], 0, 0);
            off += 8;
        } else if (proto == IPPROTO_AH) {
            off += (h[1] + 2) * 4;
        } else {
            off += (h[1] + 1) * 8;
        }
        proto = h[0];
        if (!tcp_srv_ip6_ext(proto))
            return tcp_srv_pass_outer(ctx, proto, off, c->limit);
    }
    return 0;
}

// Load the IPv4 header at c->off into h and store its protocol in *next.
// Unless that is TCP, it is an outer tunnel header: record its version, end
// c->limit at its datagram and step past it. Returns 0 when the frame is
// passed.
static __always_inline int tcp_srv_parse_outer_ip4(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h, struct tcp_srv_cursor *c,
                                                   __u8 *next)
{
    if (c->off + 20 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 20) < 0)
        return 0;
    if (h[0] < 0x45 || h[0] > 0x4f)
        return 0;
    *next = h[9];
    if ((h[6] & 0x1f) || h[7])
        return tcp_srv_pass_outer(ctx, *next, 0, 0);
    if (h[0] != 0x45 || (h[6] & 0x20)) {
        __u32 end = c->off + (((__u32)h[2] << 8) | h[3]);
        return tcp_srv_pass_outer(ctx, *next, c->off + (h[0] & 15) * 4, end);
    }
    if (*next == IPPROTO_TCP)
        return 1;
    __u32 tot = ((__u32)h[2] << 8) | h[3];
    if (tot < 20 || c->off + tot > c->limit)
        return 0;
    rep->outer_ip_ver = 4;
    __builtin_memcpy(rep->key.outer_src, h + 12, 4);
    __builtin_memcpy(rep->key.outer_dst, h + 16, 4);
    c->limit = c->off + tot;
    c->off += 20;
    return 1;
}

// tcp_srv_parse_outer_ip4 for an IPv6 header.
static __always_inline int tcp_srv_parse_outer_ip6(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h, struct tcp_srv_cursor *c,
                                                   __u8 *next)
{
    if (c->off + 40 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 40) < 0)
        return 0;
    if ((h[0] >> 4) != 6)
        return 0;
    *next = h[6];
    if (*next == IPPROTO_TCP)
        return 1;
    __u32 plen = ((__u32)h[4] << 8) | h[5];
    if (c->off + 40 + plen > c->limit)
        return 0;
    rep->outer_ip_ver = 6;
    __builtin_memcpy(rep->key.outer_src, h + 8, 16);
    __builtin_memcpy(rep->key.outer_dst, h + 24, 16);
    c->limit = c->off + 40 + plen;
    c->off += 40;
    if (tcp_srv_ip6_ext(*next))
        return tcp_srv_outer_ip6_ext(ctx, h, c, next);
    return 1;
}

// A symmetric GRE key is echoed in place. Use a distinct kind so key zero
// cannot alias unkeyed GRE, and keep both VIDs without truncating the key.
static __always_inline enum tcp_srv_next tcp_srv_parse_gre(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                           struct tcp_srv_cursor *c)
{
    if (c->off + 4 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 4) < 0)
        return TCP_SRV_NEXT_PASS;
    if ((h[0] & ~0x20) || h[1])
        return tcp_srv_pass_unsupported();
    c->proto = ((__u16)h[2] << 8) | h[3];
    c->off += 4;
    if (h[0] & 0x20) {
        __be32 key;
        if (c->off + 4 > c->limit || bpf_xdp_load_bytes(ctx, c->off, &key, 4) < 0)
            return TCP_SRV_NEXT_PASS;
        c->off += 4;
        rep->key.encap_kind = TCP_SRV_ENCAP_GRE_KEY;
        rep->key.encap_id = bpf_ntohl(key);
    } else {
        rep->key.encap_kind = TCP_SRV_ENCAP_GRE;
    }
    return tcp_srv_encap_next(c->proto);
}

// h holds the 8-byte VXLAN header at c->off.
static __always_inline enum tcp_srv_next tcp_srv_parse_vxlan(struct tcp_srv_reply *rep, const __u8 *h, struct tcp_srv_cursor *c)
{
    // VXLAN (RFC 7348)
    if (h[0] != 0x08 || h[1] || h[2] || h[3] || h[7])
        return TCP_SRV_NEXT_PASS;
    rep->key.encap_kind = TCP_SRV_ENCAP_VXLAN;
    rep->key.encap_id = ((__u32)h[4] << 16) | ((__u32)h[5] << 8) | h[6];
    c->off += 8;
    return TCP_SRV_NEXT_ETH;
}

// h holds the 8-byte fixed GENEVE header at c->off.
static __always_inline enum tcp_srv_next tcp_srv_parse_geneve(struct tcp_srv_reply *rep, const __u8 *h, struct tcp_srv_cursor *c)
{
    // GENEVE (RFC 8926): preserve options verbatim (bounded <= 64B so LCO shim fits <= 160B)
    if ((h[0] >> 6) != 0 || h[1] || h[7])
        return TCP_SRV_NEXT_PASS;
    __u32 opt_bytes = (__u32)(h[0] & 0x3f) * 4;
    if (opt_bytes > 64)
        return TCP_SRV_NEXT_PASS;
    c->proto = ((__u16)h[2] << 8) | h[3];
    rep->key.encap_kind = TCP_SRV_ENCAP_GENEVE;
    rep->key.encap_id = ((__u32)h[4] << 16) | ((__u32)h[5] << 8) | h[6];
    c->off += 8 + opt_bytes;
    if (c->off > c->limit || c->off > 176)
        return TCP_SRV_NEXT_PASS;
    return tcp_srv_encap_next(c->proto);
}

// h holds the 8-byte GTP-U header at c->off.
static __always_inline enum tcp_srv_next tcp_srv_parse_gtpu(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                            struct tcp_srv_cursor *c)
{
    // GTP-U G-PDU without extension headers, seq, or N-PDU (flags == 0x30)
    // Extension headers are asymmetric.
    if (h[0] != 0x30 || h[1] != 0xff)
        return TCP_SRV_NEXT_PASS;
    __u32 gtp_len = ((__u32)h[2] << 8) | h[3];
    if (c->off + 8 + gtp_len > c->limit)
        return TCP_SRV_NEXT_PASS;
    rep->gtpu_off = c->off;
    rep->key.encap_kind = TCP_SRV_ENCAP_GTPU;
    rep->key.encap_id = ((__u32)h[4] << 24) | ((__u32)h[5] << 16) | ((__u32)h[6] << 8) | h[7];
    c->limit = c->off + 8 + gtp_len;
    c->off += 8;
    return tcp_srv_peek_ip_version(ctx, h, c);
}

// Parse the outer UDP header at c->off, record it and end c->limit at its
// datagram, then the 8-byte tunnel header after it, chosen by the UDP
// destination port. Other ports pass.
static __always_inline enum tcp_srv_next tcp_srv_parse_udp_tunnel(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                                  struct tcp_srv_cursor *c)
{
    if (c->off + 8 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 8) < 0)
        return TCP_SRV_NEXT_PASS;
    __u16 udport = ((__u16)h[2] << 8) | h[3];
    __u32 ulen = ((__u32)h[4] << 8) | h[5];
    if (ulen < 16 || c->off + ulen > c->limit)
        return TCP_SRV_NEXT_PASS;
    rep->outer_udp_off = c->off;
    c->limit = c->off + ulen;
    c->off += 8;

    if (c->off + 8 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 8) < 0)
        return TCP_SRV_NEXT_PASS;
    if (udport == 4789)
        return tcp_srv_parse_vxlan(rep, h, c);
    if (udport == 6081)
        return tcp_srv_parse_geneve(rep, h, c);
    if (udport == 2152)
        return tcp_srv_parse_gtpu(ctx, rep, h, c);
    return TCP_SRV_NEXT_PASS;
}

static __always_inline enum tcp_srv_next tcp_srv_parse_outer(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                             struct tcp_srv_cursor *c)
{
    // Check first IP header: either bare/VLAN inner TCP or outer tunnel IP.
    __u8 next = 0;
    int ok;
    if (c->proto == ETH_P_IP)
        ok = tcp_srv_parse_outer_ip4(ctx, rep, h, c, &next);
    else if (c->proto == ETH_P_IPV6)
        ok = tcp_srv_parse_outer_ip6(ctx, rep, h, c, &next);
    else
        return TCP_SRV_NEXT_PASS;
    if (!ok)
        return TCP_SRV_NEXT_PASS;
    if (next == IPPROTO_TCP) {
        if (c->vlans)
            rep->key.encap_kind = TCP_SRV_ENCAP_VLAN;
        return TCP_SRV_NEXT_IP;
    }

    // Outer tunnel protocol dispatch (asymmetric SRv6 / GRE with C/R/S / GTP ext -> XDP_PASS).
    if (next == IPPROTO_IPIP || next == IPPROTO_IPV6) {
        rep->key.encap_kind = TCP_SRV_ENCAP_IPIP;
        c->proto = next == IPPROTO_IPIP ? ETH_P_IP : ETH_P_IPV6;
        return TCP_SRV_NEXT_IP;
    }
    if (next == IPPROTO_GRE)
        return tcp_srv_parse_gre(ctx, rep, h, c);
    if (next == IPPROTO_UDP)
        return tcp_srv_parse_udp_tunnel(ctx, rep, h, c);
    return TCP_SRV_NEXT_PASS;
}

static __always_inline enum tcp_srv_next tcp_srv_parse_inner_eth(struct xdp_md *ctx, struct tcp_srv_reply *rep, __u8 *h,
                                                                 struct tcp_srv_cursor *c)
{
    if (c->off > 192 || c->off + 14 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 14) < 0)
        return TCP_SRV_NEXT_PASS;
    rep->inner_eth_off = c->off;
    c->proto = ((__u16)h[12] << 8) | h[13];
    c->off += 14;
    if (c->proto == ETH_P_8021Q) {
        if (c->off + 4 > c->limit || bpf_xdp_load_bytes(ctx, c->off, h, 4) < 0)
            return TCP_SRV_NEXT_PASS;
        c->proto = ((__u16)h[2] << 8) | h[3];
        c->off += 4;
    }
    return TCP_SRV_NEXT_IP;
}

// Returns 1 and records the inner addresses and offsets when proto is IPv4 and
// the header at c->off is a 20-byte, unfragmented IPv4 header with TCP to a
// listen address, else 0.
static __always_inline int tcp_srv_parse_inner_ip4(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                                   __u8 *h, const struct tcp_srv_cursor *c)
{
    __u32 off = c->off;
    if (c->proto != ETH_P_IP || off + 20 > c->limit || bpf_xdp_load_bytes(ctx, off, h, 20) < 0)
        return 0;
    if (h[0] != 0x45 || h[9] != IPPROTO_TCP || (h[6] & 0x3f) || h[7])
        return 0;
    __u32 saddr, daddr;
    __builtin_memcpy(&saddr, h + 12, 4);
    __builtin_memcpy(&daddr, h + 16, 4);
    if (!cfg->any_addr && daddr != cfg->listen_ip[0])
        return 0;
    rep->src_ip[0] = saddr;
    rep->src_ip[1] = rep->src_ip[2] = rep->src_ip[3] = 0;
    rep->dst_ip[0] = daddr;
    rep->dst_ip[1] = rep->dst_ip[2] = rep->dst_ip[3] = 0;
    __u32 tot = ((__u32)h[2] << 8) | h[3];
    rep->l3_off = off;
    rep->l4_off = off + 20;
    rep->ip_end = off + tot;
    rep->inner_limit = c->limit;
    rep->payload_len = tot >= 20 ? tot - 20 : 0;
    return 1;
}

// tcp_srv_parse_inner_ip4 for an IPv6 header.
static __always_inline int tcp_srv_parse_inner_ip6(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                                   __u8 *h, const struct tcp_srv_cursor *c)
{
    __u32 off = c->off;
    if (c->proto != ETH_P_IPV6 || off + 40 > c->limit || bpf_xdp_load_bytes(ctx, off, h, 40) < 0)
        return 0;
    if ((h[0] >> 4) != 6 || h[6] != IPPROTO_TCP)
        return 0;
    __u32 src6[4], dst6[4];
    __builtin_memcpy(src6, h + 8, 16);
    __builtin_memcpy(dst6, h + 24, 16);
    if (!cfg->any_addr && (dst6[0] != cfg->listen_ip[0] || dst6[1] != cfg->listen_ip[1] || dst6[2] != cfg->listen_ip[2] ||
                           dst6[3] != cfg->listen_ip[3]))
        return 0;
    __builtin_memcpy(rep->src_ip, src6, 16);
    __builtin_memcpy(rep->dst_ip, dst6, 16);
    __u32 plen = ((__u32)h[4] << 8) | h[5];
    rep->l3_off = off;
    rep->l4_off = off + 40;
    rep->ip_end = off + 40 + plen;
    rep->inner_limit = c->limit;
    rep->payload_len = plen;
    return 1;
}

// Parse outer symmetric tunnel envelope and inner IP header into
// tcp_srv_reply_map[0] when --tcp-tunnel is enabled. Global function so
// tunnel parsing is verified once. Returns 1 if inner IP matches cfg, else 0.
__noinline int tcp_srv_parse_tunnel(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_cfg *cfg = bpf_map_lookup_elem(&tcp_srv_cfg_map, &zero);
    struct tcp_srv_reply *rep = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!cfg || !rep)
        return 0;

    tcp_srv_reset_envelope(rep);

    __u32 frame_len = (__u32)((void *)(long)ctx->data_end - (void *)(long)ctx->data);
    __u8 h[40];
    if (frame_len < 14 || bpf_xdp_load_bytes(ctx, 0, h, 14) < 0)
        return 0;

    struct tcp_srv_cursor c = {
        .off = 14,
        .limit = frame_len,
        .proto = ((__u16)h[12] << 8) | h[13],
    };
    if (!tcp_srv_parse_vlans(ctx, cfg, rep, h, &c))
        return 0;

    enum tcp_srv_next stage;
    if (c.proto == ETH_P_MPLS_UC)
        stage = tcp_srv_parse_mpls(ctx, rep, h, &c);
    else
        stage = tcp_srv_parse_outer(ctx, rep, h, &c);
    if (stage == TCP_SRV_NEXT_ETH)
        stage = tcp_srv_parse_inner_eth(ctx, rep, h, &c);
    if (stage != TCP_SRV_NEXT_IP || c.off > TCP_SRV_MAX_L3_OFF)
        return 0;
    if (cfg->ip_version == 4)
        return tcp_srv_parse_inner_ip4(ctx, cfg, rep, h, &c);
    return tcp_srv_parse_inner_ip6(ctx, cfg, rep, h, &c);
}

// Compute and write outer IPv6 UDP checksum in O(1) via Local Checksum Offload
// (LCO). Because the inner TCP segment is already finalized with a valid
// checksum, its 16-bit sum equals tcp_csum_fold(inner_pseudo + IPPROTO_TCP +
// tcp_len). Global function so bare and IPv4 paths never verify this loop.
__noinline int tcp_srv_outer_udp6_lco(struct xdp_md *ctx, __u32 outer_udp_off, __u32 l4_off, __u32 tcp_len)
{
    __u32 zero = 0;
    struct tcp_srv_reply *r = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!r)
        return -1;
    if (outer_udp_off > 100 || l4_off > TCP_SRV_MAX_L4_OFF + 4 || l4_off < outer_udp_off + 8 || tcp_len > 4096)
        return -1;
    __u32 shim_len = l4_off - outer_udp_off;
    if (shim_len > TCP_SRV_MAX_UDP_SHIM)
        return -1;

    __u8 *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    __u32 udp_len = shim_len + tcp_len;
    __u64 sum = r->outer_pseudo + IPPROTO_UDP + udp_len;
    __u16 inner = tcp_csum_fold(r->inner_pseudo + IPPROTO_TCP + tcp_len);
    if (shim_len & 1)
        inner = (inner >> 8) | (inner << 8);
    sum += inner;

#pragma unroll
    for (int j = 0; j < TCP_SRV_MAX_UDP_SHIM; j += 2) {
        if ((__u32)j < shim_len) {
            __u32 at = outer_udp_off + (__u32)j;
            asm volatile("" : "+r"(at));
            at &= 255;
            if ((void *)(data + at + 1) > end)
                return -1;
            __u16 word = (__u16)data[at] << 8;
            if ((__u32)j + 1 < shim_len) {
                if ((void *)(data + at + 2) > end)
                    return -1;
                word |= data[at + 1];
            }
            sum += word;
        }
    }
    __u16 check = tcp_csum_fold(sum);
    __u8 cb[2];
    put_be16(cb, check ? check : 0xffff);
    if (bpf_xdp_store_bytes(ctx, outer_udp_off + 6, cb, 2) < 0)
        return -1;
    return 0;
}

static __always_inline __u32 tcp_srv_opt_len(__u8 opt_kind)
{
    if (opt_kind == TCP_SRV_OPT_SYN)
        return TCP_SYN_OPT_LEN;
    if (opt_kind == TCP_SRV_OPT_TS)
        return TCP_TS_OPT_LEN;
    if (opt_kind == TCP_SRV_OPT_SYN_TS)
        return TCP_SYN_OPT_LEN + TCP_TS_OPT_LEN;
    return 0;
}

// Swaps the addresses of the IPv4 header at off and sets its total length to
// len, its TTL to 64 and a fresh checksum. The rewritten header stays in
// r->scratch[0..19] (swap temp [44..47]). scratch[40..43] is left alone
// (tcp_srv_reply_inner keeps the received ports there).
static __always_inline int tcp_srv_swap_ip4(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 off, __u32 len)
{
    if (bpf_xdp_load_bytes(ctx, off, r->scratch, 20) < 0)
        return -1;
    __builtin_memcpy(r->scratch + 44, r->scratch + 12, 4);
    __builtin_memcpy(r->scratch + 12, r->scratch + 16, 4);
    __builtin_memcpy(r->scratch + 16, r->scratch + 44, 4);
    put_be16(r->scratch + 2, len);
    r->scratch[8] = 64; // TTL
    r->scratch[10] = r->scratch[11] = 0;
    __u64 isum = 0;
    SUM16_BUF(isum, r->scratch, 20);
    put_be16(r->scratch + 10, tcp_csum_fold(isum));
    if (bpf_xdp_store_bytes(ctx, off, r->scratch, 20) < 0)
        return -1;
    return 0;
}

// Swaps the addresses of the IPv6 header at off and sets its payload length
// to len and its hop limit to 64. The rewritten header stays in
// r->scratch[0..39] (swap temp [44..59]). scratch[40..43] is left alone
// (tcp_srv_reply_inner keeps the received ports there).
static __always_inline int tcp_srv_swap_ip6(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 off, __u32 len)
{
    if (bpf_xdp_load_bytes(ctx, off, r->scratch, 40) < 0)
        return -1;
    __builtin_memcpy(r->scratch + 44, r->scratch + 8, 16);
    __builtin_memcpy(r->scratch + 8, r->scratch + 24, 16);
    __builtin_memcpy(r->scratch + 24, r->scratch + 44, 16);
    put_be16(r->scratch + 4, len);
    r->scratch[7] = 64; // hop_limit
    if (bpf_xdp_store_bytes(ctx, off, r->scratch, 40) < 0)
        return -1;
    return 0;
}

// Writes the options of opt_kind into r->scratch[20..39]: MSS and window
// scale (or four NOPs) for a SYN-ACK, then Timestamps.
static __always_inline void tcp_srv_reply_opts(struct tcp_srv_reply *r, __u8 opt_kind)
{
    if (opt_kind == TCP_SRV_OPT_SYN || opt_kind == TCP_SRV_OPT_SYN_TS) {
        r->scratch[20] = 2; // MSS
        r->scratch[21] = 4;
        put_be16(r->scratch + 22, r->mss);
        if (r->wscale != 0xFF) {
            r->scratch[24] = 1; // NOP
            r->scratch[25] = 3; // Window scale
            r->scratch[26] = 3;
            r->scratch[27] = r->wscale;
        } else {
            r->scratch[24] = 1;
            r->scratch[25] = 1;
            r->scratch[26] = 1;
            r->scratch[27] = 1;
        }
    }
    if (opt_kind == TCP_SRV_OPT_TS) {
        r->scratch[20] = 1; // NOP
        r->scratch[21] = 1; // NOP
        r->scratch[22] = 8; // Timestamps
        r->scratch[23] = 10;
        put_be32(r->scratch + 24, r->tsval);
        put_be32(r->scratch + 28, r->tsecr);
    } else if (opt_kind == TCP_SRV_OPT_SYN_TS) {
        r->scratch[28] = 1; // NOP
        r->scratch[29] = 1; // NOP
        r->scratch[30] = 8; // Timestamps
        r->scratch[31] = 10;
        put_be32(r->scratch + 32, r->tsval);
        put_be32(r->scratch + 36, r->tsecr);
    }
}

// Stores the TCP header of opt_kind's length, staged in r->scratch, at l4_off.
static __always_inline long tcp_srv_store_tcp(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 l4_off, __u8 opt_kind)
{
    if (opt_kind == TCP_SRV_OPT_SYN_TS)
        return bpf_xdp_store_bytes(ctx, l4_off, r->scratch, 40);
    if (opt_kind == TCP_SRV_OPT_TS)
        return bpf_xdp_store_bytes(ctx, l4_off, r->scratch, 32);
    if (opt_kind == TCP_SRV_OPT_SYN)
        return bpf_xdp_store_bytes(ctx, l4_off, r->scratch, 28);
    return bpf_xdp_store_bytes(ctx, l4_off, r->scratch, 20);
}

static __always_inline int tcp_srv_write_payload_large(struct xdp_md *ctx, struct tcp_srv_resp *resp, __u32 payload_off,
                                                       __u32 r_len)
{
    __u32 off = 0;
    for (int i = 0; i < 32; i++) {
        if (r_len - off < 64)
            break;
        __u32 idx = off;
        asm volatile("" : "+r"(idx));
        idx &= (TCP_SRV_MAX_RESP - 1);
        if (bpf_xdp_store_bytes(ctx, payload_off + off, &resp->data[idx], 64) < 0)
            return -1;
        off += 64;
    }
    if (off < r_len) {
        __u32 last = r_len - 64;
        __u32 idx = last;
        asm volatile("" : "+r"(idx));
        idx &= (TCP_SRV_MAX_RESP - 1);
        if (bpf_xdp_store_bytes(ctx, payload_off + last, &resp->data[idx], 64) < 0)
            return -1;
    }
    return 0;
}

static __always_inline int tcp_srv_store_small_pair(struct xdp_md *ctx, struct tcp_srv_resp *resp, __u32 payload_off, __u32 r_len,
                                                    __u32 chunk)
{
    if (bpf_xdp_store_bytes(ctx, payload_off, &resp->data[0], chunk) < 0)
        return -1;
    __u32 last = r_len - chunk;
    asm volatile("" : "+r"(last));
    last &= (chunk - 1);
    if (last > 0 && bpf_xdp_store_bytes(ctx, payload_off + last, &resp->data[last], chunk) < 0)
        return -1;
    return 0;
}

static __always_inline int tcp_srv_write_payload_small(struct xdp_md *ctx, struct tcp_srv_resp *resp, __u32 payload_off,
                                                       __u32 r_len)
{
    if (r_len >= 32)
        return tcp_srv_store_small_pair(ctx, resp, payload_off, r_len, 32);
    if (r_len >= 16)
        return tcp_srv_store_small_pair(ctx, resp, payload_off, r_len, 16);
    if (r_len >= 8)
        return tcp_srv_store_small_pair(ctx, resp, payload_off, r_len, 8);
    if (r_len >= 4)
        return tcp_srv_store_small_pair(ctx, resp, payload_off, r_len, 4);
    if (r_len >= 2)
        return tcp_srv_store_small_pair(ctx, resp, payload_off, r_len, 2);
    return bpf_xdp_store_bytes(ctx, payload_off, &resp->data[0], 1) < 0 ? -1 : 0;
}

// Copy r->resp_len bytes (1..2048) from tcp_srv_resp_map[0].data into ctx at
// r->payload_off using constant-size overlapping stores. Using a single
// overlapping 64B tail store when r_len >= 64 (and a 6-way power-of-two
// ladder for 1..63B) avoids a 33x63 verifier state explosion across loop
// exits and keeps cumulative stack flat.
__noinline int tcp_srv_write_payload(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_reply *r = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    struct tcp_srv_resp *resp = bpf_map_lookup_elem(&tcp_srv_resp_map, &zero);
    if (!r || !resp)
        return -1;
    __u32 payload_off = r->payload_off;
    __u32 r_len = r->resp_len;
    if (payload_off > TCP_SRV_MAX_L4_OFF + 40 || r_len == 0 || r_len > TCP_SRV_MAX_RESP)
        return -1;
    if (r_len >= 64)
        return tcp_srv_write_payload_large(ctx, resp, payload_off, r_len);
    return tcp_srv_write_payload_small(ctx, resp, payload_off, r_len);
}

// Rewrites the inner IP + TCP headers in place using tcp_srv_reply_map[0]
// (adjust_tail -> inner IP swap/len/csum -> inner TCP 20/28/32/40B header).
// When r->resp_len > 0, sizes the packet for the response payload and folds in
// the precomputed O(1) payload checksum from tcp_srv_resp_map[0].
// Global function using per-CPU scratch buffer to keep cumulative stack small.
__noinline int tcp_srv_reply_inner(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_reply *r = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!r)
        return -1;

    __u32 l3_off = r->l3_off;
    __u8 ip_version = r->ip_version;
    __u8 opt_kind = r->opt_kind;
    __u32 resp_len = r->resp_len;
    if (l3_off > TCP_SRV_MAX_L3_OFF || (ip_version != 4 && ip_version != 6) || opt_kind > TCP_SRV_OPT_SYN_TS ||
        resp_len > TCP_SRV_MAX_RESP)
        return -1;

    __u32 tcp_hdr_len = TCP_HDR_LEN + tcp_srv_opt_len(opt_kind);
    __u32 tcp_seg_len = tcp_hdr_len + resp_len;
    __u32 inner_ip_hdr = (ip_version == 4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr));
    __u32 l4_off = l3_off + inner_ip_hdr;
    if (l4_off > TCP_SRV_MAX_L4_OFF)
        return -1;
    __u32 hdr_len = l4_off + tcp_seg_len;

    // Ports first into scratch[40..43]: the frame is resized below, but TCP survives.
    if (bpf_xdp_load_bytes(ctx, l4_off, r->scratch + 40, 4) < 0)
        return -1;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u32 cur_len = data_end - data;
    if (cur_len != hdr_len) {
        if (bpf_xdp_adjust_tail(ctx, (int)hdr_len - (int)cur_len) < 0)
            return -1;
    }

    // Rewrite inner IP header in scratch[0..39] and compute inner TCP pseudo-header sum.
    __u64 inner_pseudo = 0;
    if (ip_version == 4) {
        if (tcp_srv_swap_ip4(ctx, r, l3_off, sizeof(struct iphdr) + tcp_seg_len) < 0)
            return -1;
        SUM16_BUF(inner_pseudo, r->scratch + 12, 8);
    } else {
        if (tcp_srv_swap_ip6(ctx, r, l3_off, tcp_seg_len) < 0)
            return -1;
        SUM16_BUF(inner_pseudo, r->scratch + 8, 32);
    }

    __u64 tsum = inner_pseudo + IPPROTO_TCP + tcp_seg_len;
    if (resp_len > 0) {
        struct tcp_srv_resp *resp = bpf_map_lookup_elem(&tcp_srv_resp_map, &zero);
        if (!resp)
            return -1;
        // Older verifiers lose the narrowed resp_len bound across stack spills.
        __u64 csum_idx = resp_len;
        asm volatile("" : "+r"(csum_idx));
        if (csum_idx > TCP_SRV_MAX_RESP)
            return -1;
        // TCP header + options is always a multiple of 4B (even), so payload
        // starts on a 16-bit boundary and csum_prefix[csum_idx] is exact.
        tsum += resp->csum_prefix[csum_idx];
    }
    __builtin_memset(r->scratch, 0, 40);
    r->scratch[0] = r->scratch[42]; // source <- received destination
    r->scratch[1] = r->scratch[43];
    r->scratch[2] = r->scratch[40];
    r->scratch[3] = r->scratch[41];
    put_be32(r->scratch + 4, r->seq);
    put_be32(r->scratch + 8, r->ack);
    r->scratch[12] = (__u8)((tcp_hdr_len / 4) << 4);
    r->scratch[13] = r->flags;
    put_be16(r->scratch + 14, 65535);
    tcp_srv_reply_opts(r, opt_kind);
    SUM16_BUF(tsum, r->scratch, 40); // unused trailing bytes are zero
    put_be16(r->scratch + 16, tcp_csum_fold(tsum));

    if (tcp_srv_store_tcp(ctx, r, l4_off, opt_kind) < 0)
        return -1;

    r->inner_pseudo = inner_pseudo;
    r->reply_tcp_len = (__u16)tcp_seg_len;
    r->payload_off = l4_off + tcp_hdr_len;
    r->hdr_len = hdr_len;
    return 0;
}

// Swaps the destination and source MACs of the Ethernet header at off,
// staged in r->scratch[0..23].
static __always_inline int tcp_srv_swap_macs(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 off)
{
    if (bpf_xdp_load_bytes(ctx, off, r->scratch, 12) < 0)
        return -1;
    __builtin_memcpy(r->scratch + 12, r->scratch + 6, 6);
    __builtin_memcpy(r->scratch + 18, r->scratch, 6);
    if (bpf_xdp_store_bytes(ctx, off, r->scratch + 12, 12) < 0)
        return -1;
    return 0;
}

// Swap inner Ethernet MACs for L2 tunnels (VXLAN, GENEVE TEB, GRE TEB).
static __always_inline int tcp_srv_reply_inner_eth(struct xdp_md *ctx, struct tcp_srv_reply *r)
{
    __u32 inner_eth_off = r->inner_eth_off;
    if (inner_eth_off == 0)
        return 0;
    if (inner_eth_off > 192)
        return -1;
    return tcp_srv_swap_macs(ctx, r, inner_eth_off);
}

// Update MPLS TTL (preserve label, TC, BOS).
static __always_inline int tcp_srv_reply_mpls(struct xdp_md *ctx, struct tcp_srv_reply *r)
{
    __u32 mpls_off = r->mpls_off;
    if (mpls_off == 0)
        return 0;
    if (mpls_off > 22)
        return -1;
    r->scratch[0] = 64;
    if (bpf_xdp_store_bytes(ctx, mpls_off + 3, r->scratch, 1) < 0)
        return -1;
    return 0;
}

// Update GTP-U payload length (inner IP total length) at gtpu_off + 2 (= udp_off + 10).
static __always_inline int tcp_srv_reply_gtpu(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 inner_len)
{
    __u32 gtpu_off = r->gtpu_off;
    if (gtpu_off == 0)
        return 0;
    if (gtpu_off > 136)
        return -1;
    put_be16(r->scratch, inner_len);
    if (bpf_xdp_store_bytes(ctx, gtpu_off + 2, r->scratch, 2) < 0)
        return -1;
    return 0;
}

// Rewrite outer IP header (for IP-in-IP, GRE, VXLAN, GENEVE, GTP-U). The
// caller bounds outer_l3_off. An IPv6 outer also saves its address sum in
// r->outer_pseudo for tcp_srv_outer_udp6_lco.
static __always_inline int tcp_srv_reply_outer_ip(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 outer_l3_off, __u32 hdr_len)
{
    __u8 outer_ip_ver = r->outer_ip_ver;
    if (outer_ip_ver == 4) {
        if (tcp_srv_swap_ip4(ctx, r, outer_l3_off, hdr_len - outer_l3_off) < 0)
            return -1;
    } else if (outer_ip_ver == 6) {
        if (tcp_srv_swap_ip6(ctx, r, outer_l3_off, hdr_len - (outer_l3_off + 40)) < 0)
            return -1;
        __u64 outer_pseudo = 0;
        SUM16_BUF(outer_pseudo, r->scratch + 8, 32);
        r->outer_pseudo = outer_pseudo;
    }
    return 0;
}

// Rewrite outer UDP header: preserve sport/dport, zero check (the IPv6 LCO runs in tcp_srv_build_reply).
static __always_inline int tcp_srv_reply_outer_udp(struct xdp_md *ctx, struct tcp_srv_reply *r, __u32 hdr_len)
{
    __u32 outer_udp_off = r->outer_udp_off;
    if (outer_udp_off == 0)
        return 0;
    if (outer_udp_off > 96 || hdr_len < outer_udp_off + 8)
        return -1;
    if (bpf_xdp_load_bytes(ctx, outer_udp_off, r->scratch, 8) < 0)
        return -1;
    put_be16(r->scratch + 4, hdr_len - outer_udp_off);
    r->scratch[6] = r->scratch[7] = 0;
    if (bpf_xdp_store_bytes(ctx, outer_udp_off, r->scratch, 8) < 0)
        return -1;
    return 0;
}

// Re-insert the outer VLAN tag the receive path stripped.
static __always_inline int tcp_srv_push_vlan(struct xdp_md *ctx, struct tcp_srv_reply *r)
{
    if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct vlan_hdr)) < 0)
        return -1;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + sizeof(struct ethhdr) + sizeof(struct vlan_hdr) > data_end)
        return -1;
    __u8 *p = data;
    __builtin_memcpy(r->scratch, p + sizeof(struct vlan_hdr), 2 * ETH_ALEN);
    __builtin_memcpy(p, r->scratch, 2 * ETH_ALEN);
    struct vlan_hdr *vh = data + 2 * ETH_ALEN + 2;
    __u16 *tpid = data + 2 * ETH_ALEN;
    *tpid = bpf_htons(r->vlan_ad ? ETH_P_8021AD : ETH_P_8021Q);
    // The original ethertype already sits at offset 16, which is exactly
    // h_vlan_encapsulated_proto of the new tag: only the TCI is written.
    vh->h_vlan_TCI = bpf_htons(((__u16)r->vlan_pcp << 13) | r->vlan_id);
    return 0;
}

// Rewrites outer Ethernet MACs and any symmetric outer tunnel headers (inner
// Ethernet MACs, MPLS TTL, GTP-U length, outer IPv4/IPv6, outer UDP length &
// zero check), then pushes a stripped outer VLAN tag LAST. Called after
// tcp_srv_reply_inner returns to keep cumulative BPF stack well under 512B.
__noinline int tcp_srv_reply_outer(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_reply *r = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!r)
        return -1;

    __u32 outer_l3_off = r->outer_l3_off;
    __u32 hdr_len = r->hdr_len;
    __u32 tcp_len = r->reply_tcp_len;
    __u32 inner_ip_hdr = (r->ip_version == 4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr));
    if (outer_l3_off > 22)
        return -1;

    // Swap outer Ethernet MACs.
    if (tcp_srv_swap_macs(ctx, r, 0) < 0)
        return -1;
    if (tcp_srv_reply_inner_eth(ctx, r) < 0)
        return -1;
    if (tcp_srv_reply_mpls(ctx, r) < 0)
        return -1;
    if (tcp_srv_reply_gtpu(ctx, r, inner_ip_hdr + tcp_len) < 0)
        return -1;
    if (tcp_srv_reply_outer_ip(ctx, r, outer_l3_off, hdr_len) < 0)
        return -1;
    if (tcp_srv_reply_outer_udp(ctx, r, hdr_len) < 0)
        return -1;
    if (r->push_vlan && tcp_srv_push_vlan(ctx, r) < 0)
        return -1;
    return 0;
}

// Inner IP fields of the received segment that xdp_rx_tcp_server reads after
// the envelope parse (tcp_srv_parse_envelope).
struct tcp_srv_env {
    __u32 l4_off;      // inner TCP header offset
    __u32 payload_len; // inner IP payload length, TCP header included
    __u32 ip_end;      // end of the inner IP datagram
    __u32 inner_limit; // enclosing tunnel or frame end bound for ip_end
    __u8 tagged;       // 1 if the configured outer vlan_id was present
};

// The received TCP segment: tcp_srv_match_listen decodes the fixed header,
// tcp_srv_check_seg the payload length and the options.
struct tcp_srv_seg {
    __u32 seq;
    __u32 ack;
    __u32 doff;        // header length in 32-bit words
    __u32 payload_len; // TCP payload length
    __u32 opt_tsval;
    __u16 win;
    __u16 opt_mss;
    __u8 flags;
    __u8 opt_ws; // peer's window scale, 0xFF = not offered
    __u8 opt_has_ts;
    __u8 opt_has_mss;
};

// Inner IPv4 header at l3_off of a frame parsed without --tcp-tunnel.
// Returns 0 unless it is a whole TCP segment to the listen address (any
// address with any_addr); otherwise stores the addresses in the flow key.
static __always_inline int tcp_srv_bare_ip4(const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep, void *data, void *data_end,
                                            __u16 proto, __u32 l3_off, struct tcp_srv_env *env)
{
    if (proto != bpf_htons(ETH_P_IP))
        return 0;
    struct iphdr *iph = data + l3_off;
    if ((void *)(iph + 1) > data_end)
        return 0;
    if (iph->ihl != 5 || iph->protocol != IPPROTO_TCP)
        return 0;
    if (!cfg->any_addr && iph->daddr != cfg->listen_ip[0])
        return 0;
    // Any fragment, including the first one (MF set, offset 0): no
    // reassembly here, so it is not a complete segment.
    if ((bpf_ntohs(iph->frag_off) & 0x3FFF) != 0)
        return 0;
    rep->key.addr[0] = iph->saddr;
    rep->key.local[0] = iph->daddr;
    env->l4_off = l3_off + sizeof(*iph);
    __u32 tot = bpf_ntohs(iph->tot_len);
    env->ip_end = l3_off + tot;
    env->payload_len = tot >= sizeof(*iph) ? tot - sizeof(*iph) : 0;
    return 1;
}

// Inner IPv6 header at l3_off of a frame parsed without --tcp-tunnel.
// Returns 0 unless it carries TCP to the listen address (any address with
// any_addr); otherwise stores the addresses in the flow key.
static __always_inline int tcp_srv_bare_ip6(const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep, void *data, void *data_end,
                                            __u16 proto, __u32 l3_off, struct tcp_srv_env *env)
{
    if (proto != bpf_htons(ETH_P_IPV6))
        return 0;
    struct ipv6hdr *ip6h = data + l3_off;
    if ((void *)(ip6h + 1) > data_end)
        return 0;
    if (ip6h->nexthdr != IPPROTO_TCP)
        return 0;
    if (!cfg->any_addr &&
        (ip6h->daddr.in6_u.u6_addr32[0] != cfg->listen_ip[0] || ip6h->daddr.in6_u.u6_addr32[1] != cfg->listen_ip[1] ||
         ip6h->daddr.in6_u.u6_addr32[2] != cfg->listen_ip[2] || ip6h->daddr.in6_u.u6_addr32[3] != cfg->listen_ip[3]))
        return 0;
    rep->key.addr[0] = ip6h->saddr.in6_u.u6_addr32[0];
    rep->key.addr[1] = ip6h->saddr.in6_u.u6_addr32[1];
    rep->key.addr[2] = ip6h->saddr.in6_u.u6_addr32[2];
    rep->key.addr[3] = ip6h->saddr.in6_u.u6_addr32[3];
    rep->key.local[0] = ip6h->daddr.in6_u.u6_addr32[0];
    rep->key.local[1] = ip6h->daddr.in6_u.u6_addr32[1];
    rep->key.local[2] = ip6h->daddr.in6_u.u6_addr32[2];
    rep->key.local[3] = ip6h->daddr.in6_u.u6_addr32[3];
    env->l4_off = l3_off + sizeof(*ip6h);
    env->payload_len = bpf_ntohs(ip6h->payload_len);
    env->ip_end = env->l4_off + env->payload_len;
    return 1;
}

// Frame without --tcp-tunnel: Ethernet, at most the configured VLAN tag,
// then the inner IP header of cfg->ip_version. Fills env and the key's
// addresses, and stores the offsets the reply helpers read in rep. Returns 0
// to pass the frame.
static __always_inline int tcp_srv_parse_bare(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                              struct tcp_srv_env *env)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;

    __u16 proto = eth->h_proto;
    __u32 l3_off = sizeof(*eth);
    __u8 tagged = 0;
    if (tcp_srv_is_vlan(bpf_ntohs(proto))) {
        struct vlan_hdr *vh = data + l3_off;
        if (!cfg->vlan_id || (void *)(vh + 1) > data_end)
            return 0;
        if ((bpf_ntohs(vh->h_vlan_TCI) & 0x0FFF) != cfg->vlan_id)
            return tcp_srv_pass_mismatch();
        proto = vh->h_vlan_encapsulated_proto;
        l3_off += sizeof(*vh);
        tagged = 1;
    }

    env->inner_limit = (__u32)(data_end - data);
    int ok;
    if (cfg->ip_version == 4)
        ok = tcp_srv_bare_ip4(cfg, rep, data, data_end, proto, l3_off, env);
    else
        ok = tcp_srv_bare_ip6(cfg, rep, data, data_end, proto, l3_off, env);
    if (!ok)
        return 0;
    env->tagged = tagged;
    rep->outer_l3_off = l3_off;
    rep->outer_udp_off = 0;
    rep->gtpu_off = 0;
    rep->mpls_off = 0;
    rep->inner_eth_off = 0;
    rep->outer_ip_ver = 0;
    rep->outer_vlans = tagged;
    rep->l3_off = l3_off;
    rep->l4_off = env->l4_off;
    return 1;
}

// Parses the envelope of the frame (tcp_srv_parse_tunnel with --tcp-tunnel,
// tcp_srv_parse_bare without), fills env and the flow key's addresses and
// tunnel fields. Returns 0 to pass the frame.
//
// Keep the tunnel branch first: clang emits it as the fall-through, which
// the verifier walks first, and its state (offsets loaded from rep) is wider
// than the bare paths' constant offsets, so those are pruned against it.
// With the bare branch first, xdp_rx_tcp_server took about a quarter more
// processed instructions on kernel 7.0.
static __always_inline int tcp_srv_parse_envelope(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                                  struct tcp_srv_env *env)
{
    if (cfg->tunnel) {
        if (!tcp_srv_parse_tunnel(ctx))
            return 0;
        env->l4_off = rep->l4_off;
        env->ip_end = rep->ip_end;
        env->inner_limit = rep->inner_limit;
        env->payload_len = rep->payload_len;
        env->tagged = rep->tagged;
        __builtin_memcpy(rep->key.addr, rep->src_ip, 16);
        __builtin_memcpy(rep->key.local, rep->dst_ip, 16);
        rep->key.outer_ip_ver = rep->outer_ip_ver;
        return 1;
    }
    return tcp_srv_parse_bare(ctx, cfg, rep, env);
}

// Loads the TCP header at l4_off into rep->scratch and looks its destination
// port up in the listen bitmap. On a match, stores both ports in the flow key
// and decodes seq, ack, doff and flags into seg. Returns 0 to pass the frame.
static __always_inline int tcp_srv_match_listen(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                                __u32 l4_off, struct tcp_srv_seg *seg)
{
    if (l4_off > TCP_SRV_MAX_L4_OFF)
        return 0;
    if (bpf_xdp_load_bytes(ctx, l4_off, rep->scratch, TCP_HDR_LEN) < 0)
        return 0;

    __u16 sport = ((__u16)rep->scratch[0] << 8) | rep->scratch[1];
    __u16 dport = ((__u16)rep->scratch[2] << 8) | rep->scratch[3];
    if (!(cfg->listen_ports[(dport >> 5) & 2047] & (1U << (dport & 31))))
        return 0;
    rep->key.port = sport;
    rep->key.local_port = dport;

    seg->seq = ((__u32)rep->scratch[4] << 24) | ((__u32)rep->scratch[5] << 16) | ((__u32)rep->scratch[6] << 8) | rep->scratch[7];
    seg->ack = ((__u32)rep->scratch[8] << 24) | ((__u32)rep->scratch[9] << 16) | ((__u32)rep->scratch[10] << 8) | rep->scratch[11];
    seg->doff = rep->scratch[12] >> 4;
    seg->flags = rep->scratch[13];
    seg->win = ((__u16)rep->scratch[14] << 8) | rep->scratch[15];
    return 1;
}

// Sets seg's payload length and options (tcp_srv_parse_opts). Returns 0 when
// the lengths or options do not fit the frame: the caller drops the segment
// as bad_len.
static __always_inline int tcp_srv_check_seg(struct xdp_md *ctx, const struct tcp_srv_reply *rep, const struct tcp_srv_env *env,
                                             struct tcp_srv_seg *seg)
{
    __u32 hl = seg->doff * 4;
    // The declared lengths must fit in the enclosing frame/tunnel (trailing
    // Ethernet padding is fine) and leave room for the TCP header; otherwise
    // the segment would be acked for bytes that never arrived.
    if (hl < TCP_HDR_LEN || env->payload_len < hl || env->ip_end > env->inner_limit)
        return 0;
    seg->payload_len = env->payload_len - hl;

    seg->opt_ws = 0xFF;
    seg->opt_has_ts = 0;
    seg->opt_has_mss = 0;
    seg->opt_mss = 0;
    seg->opt_tsval = 0;
    if (seg->doff > 5) {
        if (tcp_srv_parse_opts(ctx, env->l4_off, seg->doff) < 0)
            return 0;
        seg->opt_ws = rep->opt_ws;
        seg->opt_has_ts = rep->opt_has_ts;
        seg->opt_has_mss = rep->opt_has_mss;
        seg->opt_mss = rep->opt_mss;
        seg->opt_tsval = rep->opt_tsval;
    }
    return 1;
}

// What xdp_rx_tcp_server does with a segment after the state machine.
enum tcp_srv_verdict {
    TCP_SRV_NEXT = 0,     // tcp_srv_check_ts only: the later checks decide
    TCP_SRV_SEND,         // send the reply in struct tcp_srv_decision
    TCP_SRV_ABNORMAL_ACK, // send unacked response/FIN or bare ACK of current state
    TCP_SRV_DROP,         // drop, releasing the flow's lock if held
    TCP_SRV_NEW_ISN,      // SYN that inserts a flow or recycles the locked one
    TCP_SRV_DELETE,       // delete the flow (RST at rcv_nxt, ACK of our FIN)
};

// Staged +1 counter increments for struct tcp_srv_decision.stats, committed
// only after tcp_srv_build_reply succeeds (or when no reply frame is built) so
// a failed build touches only build_errors and counters never decrease.
enum {
    TCP_SRV_B_ACCEPTED = 0,
    TCP_SRV_B_DATA_SEGS = 1,
    TCP_SRV_B_ACKS_SENT = 2,
    TCP_SRV_B_SYN_RCVD = 3,
    TCP_SRV_B_SYNACK_SENT = 4,
    TCP_SRV_B_FIN_RCVD = 5,
    TCP_SRV_B_FIN_SENT = 6,
    TCP_SRV_B_CLOSED = 7,
    TCP_SRV_B_RECYCLED = 8,
    TCP_SRV_B_RECYCLED_EST = 9,
    TCP_SRV_B_DUP_ACKS_SENT = 10,
    TCP_SRV_B_OUT_OF_ORDER = 11,
    TCP_SRV_B_RST_RCVD = 12,
    TCP_SRV_B_STRAY = 13,
    TCP_SRV_B_UNEXPECTED = 14,
    TCP_SRV_B_RST_SENT = 15,
    TCP_SRV_B_MTU_DROPS = 16,
    TCP_SRV_B_CHALLENGE_ACKS = 17,
    TCP_SRV_B_PAWS_DROPS = 18,
    TCP_SRV_B_TS_MISSING = 19,
    TCP_SRV_B_RESP_SENT = 20,
    TCP_SRV_B_RESP_TOO_LARGE = 21,
    TCP_SRV_B_RESP_RETRANSMITS = 22,
    TCP_SRV_B_RESP_WND_SUPPRESSED = 23,

    TCP_SRV_S_ACCEPTED = 1U << TCP_SRV_B_ACCEPTED,
    TCP_SRV_S_DATA_SEGS = 1U << TCP_SRV_B_DATA_SEGS,
    TCP_SRV_S_ACKS_SENT = 1U << TCP_SRV_B_ACKS_SENT,
    TCP_SRV_S_SYN_RCVD = 1U << TCP_SRV_B_SYN_RCVD,
    TCP_SRV_S_SYNACK_SENT = 1U << TCP_SRV_B_SYNACK_SENT,
    TCP_SRV_S_FIN_RCVD = 1U << TCP_SRV_B_FIN_RCVD,
    TCP_SRV_S_FIN_SENT = 1U << TCP_SRV_B_FIN_SENT,
    TCP_SRV_S_CLOSED = 1U << TCP_SRV_B_CLOSED,
    TCP_SRV_S_RECYCLED = 1U << TCP_SRV_B_RECYCLED,
    TCP_SRV_S_RECYCLED_EST = 1U << TCP_SRV_B_RECYCLED_EST,
    TCP_SRV_S_DUP_ACKS_SENT = 1U << TCP_SRV_B_DUP_ACKS_SENT,
    TCP_SRV_S_OUT_OF_ORDER = 1U << TCP_SRV_B_OUT_OF_ORDER,
    TCP_SRV_S_RST_RCVD = 1U << TCP_SRV_B_RST_RCVD,
    TCP_SRV_S_STRAY = 1U << TCP_SRV_B_STRAY,
    TCP_SRV_S_UNEXPECTED = 1U << TCP_SRV_B_UNEXPECTED,
    TCP_SRV_S_RST_SENT = 1U << TCP_SRV_B_RST_SENT,
    TCP_SRV_S_MTU_DROPS = 1U << TCP_SRV_B_MTU_DROPS,
    TCP_SRV_S_CHALLENGE_ACKS = 1U << TCP_SRV_B_CHALLENGE_ACKS,
    TCP_SRV_S_PAWS_DROPS = 1U << TCP_SRV_B_PAWS_DROPS,
    TCP_SRV_S_TS_MISSING = 1U << TCP_SRV_B_TS_MISSING,
    TCP_SRV_S_RESP_SENT = 1U << TCP_SRV_B_RESP_SENT,
    TCP_SRV_S_RESP_TOO_LARGE = 1U << TCP_SRV_B_RESP_TOO_LARGE,
    TCP_SRV_S_RESP_RETRANSMITS = 1U << TCP_SRV_B_RESP_RETRANSMITS,
    TCP_SRV_S_RESP_WND_SUPPRESSED = 1U << TCP_SRV_B_RESP_WND_SUPPRESSED,
};

#define TCP_SRV_S_DATA_MASK (TCP_SRV_S_ACCEPTED | TCP_SRV_S_DATA_SEGS | TCP_SRV_S_ACKS_SENT)
#define TCP_SRV_S_CTRL_MASK ((1U << 10) - 1 - TCP_SRV_S_DATA_MASK)
#define TCP_SRV_S_ERR_MASK ((TCP_SRV_S_RESP_SENT - 1) ^ (TCP_SRV_S_DUP_ACKS_SENT - 1))
#define TCP_SRV_S_RESP_MASK                                                                                                        \
    (TCP_SRV_S_RESP_SENT | TCP_SRV_S_RESP_TOO_LARGE | TCP_SRV_S_RESP_RETRANSMITS | TCP_SRV_S_RESP_WND_SUPPRESSED)

// tcp_srv_decide and the helpers it calls, and tcp_srv_recycle, run with
// f->busy held whenever xdp_rx_tcp_server found a flow (a pre-segment snapshot
// of *f is saved in rep->new_flow before tcp_srv_decide, while counter
// increments are staged in d->stats / d->rx_bytes). busy is an atomic flag,
// not a bpf_spin_lock, so BPF helper calls are allowed under it:
// xdp_rx_tcp_server draws the ISN and deletes the flow while holding busy. The
// state-machine helpers never unlock f and never end the program:
// xdp_rx_tcp_server releases f at drop: or inside tcp_srv_send_reply, which
// keeps busy held across tcp_srv_build_reply, commits d->stats only after the
// build succeeds, and rolls *f back on a failed build so only build_errors
// changes and counters never decrease. After a delete that succeeded or found
// no entry, busy is left set (delete poisoning). The flow insert is in
// tcp_srv_insert, which runs only when no flow was found, so without the lock.

// ACK of the flow's current state.
static __always_inline void tcp_srv_ack_now(const struct tcp_srv_flow *f, struct tcp_srv_decision *d)
{
    d->seq = f->snd_nxt;
    d->ack = f->rcv_nxt;
    d->flags = TCPF_ACK;
}

// Our FIN+ACK again (snd_nxt already counts the FIN).
static __always_inline void tcp_srv_resend_fin(const struct tcp_srv_flow *f, struct tcp_srv_decision *d)
{
    d->seq = f->snd_nxt - 1;
    d->ack = f->rcv_nxt;
    d->flags = TCPF_FIN | TCPF_ACK;
    d->stats |= TCP_SRV_S_FIN_SENT;
}

// Reply on abnormal paths (PAWS reject, challenge ACK, ack > snd_nxt): while a
// response or our FIN is unacknowledged, send that carrying ack = rcv_nxt so an
// old duplicate cannot acknowledge a request whose response was lost; otherwise
// send a bare ACK.
static __always_inline void tcp_srv_abnormal_reply(const struct tcp_srv_flow *f, struct tcp_srv_decision *d)
{
    if (f->resp_in_flight != 0) {
        d->seq = f->snd_una;
        d->ack = f->rcv_nxt;
        d->flags = TCPF_ACK | TCPF_PSH | (f->fin_sent ? TCPF_FIN : 0);
        d->resp_len = f->resp_in_flight;
        d->stats |= TCP_SRV_S_RESP_RETRANSMITS | TCP_SRV_S_ACKS_SENT;
        return;
    }
    if (f->fin_sent && f->snd_una != f->snd_nxt) {
        tcp_srv_resend_fin(f, d);
        return;
    }
    tcp_srv_ack_now(f, d);
    if (!(d->stats & TCP_SRV_S_CHALLENGE_ACKS))
        d->stats |= TCP_SRV_S_ACKS_SENT;
}

static __always_inline void tcp_srv_synack(struct tcp_srv_decision *d, __u32 iss, __u32 rcv_nxt, __u8 wscale_ok)
{
    d->seq = iss;
    d->ack = rcv_nxt;
    d->wscale = wscale_ok ? 7 : 0xFF;
    d->flags = TCPF_SYN | TCPF_ACK;
    d->syn_opts = 1;
    d->stats |= TCP_SRV_S_SYNACK_SENT;
}

static __always_inline enum tcp_srv_verdict tcp_srv_on_rst(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                                           struct tcp_srv_decision *d)
{
    d->stats |= TCP_SRV_S_RST_RCVD;
    if (!f)
        return TCP_SRV_DROP;
    // RFC 5961 3.2: only an RST at exactly rcv_nxt removes the flow. A
    // stale RST (an earlier connection on this 4-tuple) or a spoofed one
    // gets a challenge reply on a synchronized flow (a genuine peer answers
    // with an RST at the right seq) and is ignored in SYN_RCVD.
    // RFC 7323 5.2: RST is never subjected to PAWS.
    if (seg->seq == f->rcv_nxt) {
        // TIME_WAIT was already counted in st->closed; avoid double-counting.
        d->gone = (f->state != TS_SYN_RCVD && f->state != TS_TIME_WAIT) ? TCP_SRV_GONE_RESET_EST : TCP_SRV_GONE_NONE;
        return TCP_SRV_DELETE;
    }
    if (f->state == TS_SYN_RCVD)
        return TCP_SRV_DROP;
    d->stats |= TCP_SRV_S_CHALLENGE_ACKS;
    return TCP_SRV_ABNORMAL_ACK;
}

// Clamp advertised MSS dynamically for outer tunnel overhead against device
// MTU. Returns 0 when the MTU leaves no room for 64 bytes of payload.
static __always_inline int tcp_srv_clamp_mss(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep, __u32 l4_off,
                                             __u16 *mss)
{
    if (!cfg->tunnel || cfg->mtu == 0)
        return 1;
    __u32 overhead = (l4_off - rep->outer_l3_off) + TCP_HDR_LEN;
    if (rep->outer_vlans >= 2)
        overhead += 4;
    if (cfg->mtu < overhead + 64)
        return 0;
    __u32 max_mss = cfg->mtu - overhead;
    if (max_mss < *mss)
        *mss = (__u16)max_mss;
    return 1;
}

static __always_inline __u16 tcp_srv_peer_mss(const struct tcp_srv_cfg *cfg, const struct tcp_srv_seg *seg)
{
    if (seg->opt_has_mss)
        return seg->opt_mss;
    return cfg->ip_version == 6 ? TCP_SRV_DEFAULT_MSS_V6 : TCP_SRV_DEFAULT_MSS_V4;
}

static __always_inline __u8 tcp_srv_peer_wscale(const struct tcp_srv_seg *seg)
{
    return seg->opt_ws != 0xFF ? seg->opt_ws : 0;
}

// SYN without ACK. TCP_SRV_NEW_ISN: xdp_rx_tcp_server draws the ISN and
// recycles f or inserts a new flow.
static __always_inline enum tcp_srv_verdict tcp_srv_on_syn(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                                           struct tcp_srv_flow *f, __u32 l4_off, const struct tcp_srv_seg *seg,
                                                           __u64 now, struct tcp_srv_decision *d)
{
    d->stats |= TCP_SRV_S_SYN_RCVD;
    if (f && f->state == TS_ESTABLISHED) {
        // RFC 5961 4.2: a SYN on an established flow is either a delayed
        // duplicate (replacing the flow would break a live transfer) or
        // a peer that restarted on the same port. Answer with a challenge
        // reply (carrying ack = rcv_nxt): a restarted peer resets the old
        // flow with an RST at rcv_nxt and retries its SYN; a duplicate is
        // harmless.
        d->stats |= TCP_SRV_S_CHALLENGE_ACKS;
        return TCP_SRV_ABNORMAL_ACK;
    }
    if (!tcp_srv_clamp_mss(cfg, rep, l4_off, &d->mss)) {
        d->stats |= TCP_SRV_S_MTU_DROPS;
        return TCP_SRV_DROP;
    }
    if (f && f->state == TS_SYN_RCVD && f->rcv_nxt == seg->seq + 1) {
        // Same SYN again: our SYN-ACK was lost, resend the same one. The
        // entry is alive: refresh its age for the control-plane sweeper.
        f->last_ns = now;
        f->wscale_ok = (seg->opt_ws != 0xFF);
        f->peer_wscale = tcp_srv_peer_wscale(seg);
        f->peer_mss = tcp_srv_peer_mss(cfg, seg);
        f->ts_ok = seg->opt_has_ts;
        f->ts_recent = seg->opt_has_ts ? seg->opt_tsval : 0;
        tcp_srv_synack(d, f->iss, f->rcv_nxt, f->wscale_ok);
        return TCP_SRV_SEND;
    }
    return TCP_SRV_NEW_ISN;
}

// A segment that is neither an RST nor a bare SYN, and no flow: never seen,
// swept, or evicted by the LRU. Reset it so a Linux client fails fast instead
// of hanging (RFC 9293 3.10.7.1): <SEQ=SEG.ACK><CTL=RST> if the segment has
// an ACK, else <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>.
static __always_inline void tcp_srv_on_stray(const struct tcp_srv_seg *seg, struct tcp_srv_decision *d)
{
    if (seg->flags & TCPF_ACK) {
        d->seq = seg->ack;
        d->flags = TCPF_RST;
    } else {
        d->seq = 0;
        d->ack = seg->seq + seg->payload_len + ((seg->flags & TCPF_FIN) ? 1 : 0);
        d->flags = TCPF_RST | TCPF_ACK;
    }
    d->stats |= TCP_SRV_S_STRAY | TCP_SRV_S_RST_SENT;
}

// RFC 7323 checks on a flow that negotiated Timestamps.
static __always_inline enum tcp_srv_verdict tcp_srv_check_ts(const struct tcp_srv_flow *f, const struct tcp_srv_seg *seg, __u64 now,
                                                             struct tcp_srv_decision *d)
{
    if (!f->ts_ok)
        return TCP_SRV_NEXT;
    if (!seg->opt_has_ts) {
        // RFC 7323 3.2: drop non-RST segment missing negotiated TSopt.
        d->stats |= TCP_SRV_S_TS_MISSING;
        return TCP_SRV_DROP;
    }
    if ((__s32)(seg->opt_tsval - f->ts_recent) < 0 && (now <= f->last_ns || now - f->last_ns < TCP_SRV_PAWS_IDLE_NS)) {
        // RFC 7323 5.2: PAWS reject; answer with unacked response/FIN or current ACK.
        d->stats |= TCP_SRV_S_PAWS_DROPS;
        return TCP_SRV_ABNORMAL_ACK;
    }
    return TCP_SRV_NEXT;
}

// What the sequence number and payload of an acceptable segment ask for when
// no response is currently in flight.
struct tcp_srv_rx {
    __u8 need_ack;
    __u8 fin_in_order; // a FIN on this segment is in order
    __u8 send_resp;    // accumulated request bytes reached cfg->req_bytes and response fits
    __u8 dup_data;     // payload_len > 0 with end <= rcv_nxt
    __u8 ooo;          // seq > rcv_nxt (hole before payload or empty segment)
};

// Returns 1 when R plus any negotiated TCP options fits both the peer's MSS
// (RFC 9293 / RFC 6691) and the device MTU.
static __always_inline int tcp_srv_resp_fits(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                             const struct tcp_srv_flow *f, __u32 l4_off)
{
    __u32 tcp_opt_len = f->ts_ok ? TCP_TS_OPT_LEN : 0;
    if ((__u32)cfg->resp_bytes + tcp_opt_len > (__u32)f->peer_mss)
        return 0;
    if (cfg->mtu == 0)
        return 1;
    __u32 total_l3 = (l4_off - rep->outer_l3_off) + TCP_HDR_LEN + tcp_opt_len + cfg->resp_bytes;
    if (rep->outer_vlans >= 2)
        total_l3 += 4;
    return total_l3 <= cfg->mtu;
}

static __always_inline __u32 tcp_srv_accum_req(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                               struct tcp_srv_flow *f, __u32 l4_off, __u32 n, struct tcp_srv_rx *rx,
                                               struct tcp_srv_decision *d)
{
    __u32 need = f->req_bytes < cfg->req_bytes ? cfg->req_bytes - f->req_bytes : 0;
    if (n < need) {
        f->req_bytes += n;
        return n;
    }
    f->req_bytes = 0;
    if (!tcp_srv_resp_fits(cfg, rep, f, l4_off)) {
        d->stats |= TCP_SRV_S_RESP_TOO_LARGE;
        rx->need_ack = 1;
        return n;
    }
    if (n > need) {
        n = need;
        rx->fin_in_order = 0;
    }
    rx->send_resp = 1;
    return n;
}

// Takes the bytes of an ESTABLISHED or FIN_WAIT segment beyond rcv_nxt (end is
// its end sequence number). With --tcp-respond in ESTABLISHED, accepts bytes
// only up to the next Q boundary when the response fits so collapsed or
// coalesced requests are served one request at a time and the peer retransmits
// the unaccepted tail.
static __always_inline void tcp_srv_take_bytes(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                               struct tcp_srv_flow *f, __u32 l4_off, const struct tcp_srv_seg *seg, __u32 end,
                                               __u8 state, struct tcp_srv_rx *rx, struct tcp_srv_decision *d)
{
    __u32 n = end - f->rcv_nxt;
    __u8 trimmed = (seg->seq != f->rcv_nxt);
    if (state == TS_ESTABLISHED && cfg->resp_bytes != 0 && cfg->req_bytes != 0)
        n = tcp_srv_accum_req(cfg, rep, f, l4_off, n, rx, d);
    f->rcv_nxt += n;
    f->bytes_rcvd += n;
    d->rx_bytes = n;
    d->stats |= TCP_SRV_S_DATA_SEGS;
    f->unacked_segs++;
    if (state == TS_FIN_WAIT || f->unacked_segs >= cfg->ack_every || (seg->flags & (TCPF_PSH | TCPF_FIN)) || trimmed)
        rx->need_ack = 1;
}

static __always_inline struct tcp_srv_rx tcp_srv_on_data(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                                         struct tcp_srv_flow *f, __u32 l4_off, const struct tcp_srv_seg *seg,
                                                         __u8 state, struct tcp_srv_decision *d)
{
    struct tcp_srv_rx rx = {};
    __u32 seq = seg->seq;
    __u32 rcv_nxt = f->rcv_nxt;
    if (seg->payload_len == 0) {
        if (seq == rcv_nxt) {
            rx.fin_in_order = 1;
        } else if (seq_after(rcv_nxt, seq)) {
            // Keepalive probe (seq = rcv_nxt - 1) or old empty segment:
            // answer with the current rcv_nxt (RFC 9293 3.10.7.4).
            rx.need_ack = 1;
        } else if (seg->flags & TCPF_FIN) {
            // FIN ahead of missing data: duplicate ACK, FIN not accepted.
            rx.need_ack = 1;
            rx.ooo = 1;
        }
        // An in-window pure ACK (len == 0, no FIN, seq > rcv_nxt because the
        // peer holds unacknowledged bytes beyond rcv_nxt) needs no ACK reply.
        return rx;
    }
    __u32 end = seq + seg->payload_len;
    if (!seq_after(seq, rcv_nxt) && seq_after(end, rcv_nxt)) {
        // Starts at or before rcv_nxt and carries new bytes. A
        // retransmission may be repacketized, so only the part beyond
        // rcv_nxt is new (RFC 9293 3.10.7.4 trimming).
        rx.fin_in_order = 1;
        if (state == TS_ESTABLISHED || state == TS_FIN_WAIT)
            tcp_srv_take_bytes(cfg, rep, f, l4_off, seg, end, state, &rx, d);
        else
            rx.need_ack = 1; // data after peer FIN in LAST_ACK: ignore and ack rcv_nxt
    } else if (!seq_after(end, rcv_nxt)) {
        // Duplicate / already received: ack what we have. A FIN right
        // after the duplicate data is still in order.
        rx.need_ack = 1;
        rx.dup_data = 1;
        rx.fin_in_order = (end == rcv_nxt);
    } else {
        // Hole before this segment: duplicate ACK triggers the peer's
        // fast retransmit. The segment (and any FIN on it) is discarded.
        d->stats |= TCP_SRV_S_OUT_OF_ORDER;
        rx.need_ack = 1;
        rx.ooo = 1;
    }
    return rx;
}

// TIME_WAIT: both FINs already exchanged and st->closed counted. Only
// re-ack a peer FIN retransmission so the peer finishes cleanly.
static __always_inline enum tcp_srv_verdict tcp_srv_on_time_wait(const struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                                                 struct tcp_srv_decision *d)
{
    if (seg->flags & TCPF_FIN) {
        tcp_srv_ack_now(f, d);
        d->stats |= TCP_SRV_S_ACKS_SENT;
        return TCP_SRV_SEND;
    }
    return TCP_SRV_DROP;
}

static __always_inline __u32 tcp_srv_peer_wnd(const struct tcp_srv_flow *f, const struct tcp_srv_seg *seg)
{
    return (__u32)seg->win << (f->peer_wscale & 15);
}

// Advance snd_una once the single outstanding response (and/or FIN) is
// acknowledged. A partial ACK below data_end leaves snd_una unchanged so the
// whole R-byte response can be resent.
static __always_inline void tcp_srv_advance_ack(struct tcp_srv_flow *f, __u32 ack)
{
    if (!seq_after(ack, f->snd_una))
        return;
    __u32 data_end = f->snd_nxt - f->fin_sent;
    if (seq_after(data_end, ack))
        return;
    f->snd_una = ack;
    f->resp_in_flight = 0;
    f->resp_wnd_blocked = 0;
}

// Retransmit the unacknowledged response [snd_una, snd_una + resp_in_flight)
// carrying ack = rcv_nxt (and FIN when piggybacked), unless the peer
// advertises a scaled receive window smaller than R (marking the flow so a
// later window update in ESTABLISHED can resend it once).
static __always_inline enum tcp_srv_verdict tcp_srv_retrans_inflight(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                                                     struct tcp_srv_decision *d)
{
    if (tcp_srv_peer_wnd(f, seg) < f->resp_in_flight) {
        f->resp_wnd_blocked = 1;
        d->stats |= TCP_SRV_S_RESP_WND_SUPPRESSED;
        return TCP_SRV_DROP;
    }
    f->resp_wnd_blocked = 0;
    __u8 piggy_fin = f->fin_sent ? TCPF_FIN : 0;
    d->seq = f->snd_una;
    d->ack = f->rcv_nxt;
    d->flags = TCPF_ACK | TCPF_PSH | piggy_fin;
    d->resp_len = f->resp_in_flight;
    f->unacked_segs = 0;
    d->stats |= TCP_SRV_S_RESP_RETRANSMITS | TCP_SRV_S_ACKS_SENT;
    return TCP_SRV_SEND;
}

static __always_inline enum tcp_srv_verdict tcp_srv_in_order_fin_inflight(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                                                          __u8 state, struct tcp_srv_decision *d)
{
    if (seg->payload_len > 0) {
        if (tcp_srv_peer_wnd(f, seg) < f->resp_in_flight) {
            f->resp_wnd_blocked = 1;
            d->stats |= TCP_SRV_S_RESP_WND_SUPPRESSED;
            return TCP_SRV_DROP;
        }
        f->rcv_nxt += 1;
        f->state = TS_LAST_ACK;
        d->stats |= TCP_SRV_S_FIN_RCVD;
        if (state == TS_ESTABLISHED) {
            f->fin_sent = 1;
            f->snd_nxt += 1;
            d->stats |= TCP_SRV_S_FIN_SENT;
        }
        return tcp_srv_retrans_inflight(f, seg, d);
    }
    f->rcv_nxt += 1;
    f->state = TS_LAST_ACK;
    f->unacked_segs = 0;
    d->stats |= TCP_SRV_S_FIN_RCVD;
    if (state == TS_ESTABLISHED) {
        f->fin_sent = 1;
        d->seq = f->snd_nxt;
        f->snd_nxt += 1;
        d->ack = f->rcv_nxt;
        d->flags = TCPF_FIN | TCPF_ACK;
        d->stats |= TCP_SRV_S_FIN_SENT;
        return TCP_SRV_SEND;
    }
    tcp_srv_resend_fin(f, d);
    return TCP_SRV_SEND;
}

static __always_inline int tcp_srv_drop_est_pure_ack(const struct tcp_srv_flow *f, const struct tcp_srv_seg *seg)
{
    return !f->fin_sent && seg->payload_len == 0 && !(seg->flags & TCPF_FIN) && !seq_after(f->rcv_nxt, seg->seq) &&
           !f->resp_wnd_blocked && tcp_srv_peer_wnd(f, seg) >= f->resp_in_flight;
}

// One request at a time while a response is still unacknowledged after
// processing seg->ack:
// - out-of-order segment (seq > rcv_nxt): pure duplicate ACK (no payload) so
//   the peer can fast-retransmit;
// - new data (and any FIN piggybacked on it): do not accept bytes or FIN,
//   resend the outstanding response carrying ack = rcv_nxt;
// - in-order FIN: accept the FIN; if accompanied by duplicate data (collapsed
//   request tail + FIN), answer with the response plus our FIN, otherwise
//   with our FIN sequenced after the response;
// - in ESTABLISHED, drop a pure ACK at seq >= rcv_nxt unless the response was
//   sent into or withheld from a scaled window < R (where the first pure ACK
//   opening the window to >= R resends once); keep resends for duplicate data,
//   keepalives (seq < rcv_nxt), and pure dup ACKs in FIN_WAIT / LAST_ACK.
static __always_inline enum tcp_srv_verdict tcp_srv_on_inflight(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg, __u8 state,
                                                                struct tcp_srv_decision *d)
{
    __u32 seq = seg->seq;
    __u32 rcv_nxt = f->rcv_nxt;
    if (seq_after(seq, rcv_nxt) && (seg->payload_len > 0 || (seg->flags & TCPF_FIN))) {
        if (seg->payload_len > 0)
            d->stats |= TCP_SRV_S_OUT_OF_ORDER;
        f->unacked_segs = 0;
        tcp_srv_ack_now(f, d);
        d->stats |= TCP_SRV_S_ACKS_SENT | TCP_SRV_S_DUP_ACKS_SENT;
        return TCP_SRV_SEND;
    }
    __u32 end = seq + seg->payload_len;
    if (!seq_after(seq, rcv_nxt) && seq_after(end, rcv_nxt))
        return tcp_srv_retrans_inflight(f, seg, d);
    if ((seg->flags & TCPF_FIN) && end == rcv_nxt && (state == TS_ESTABLISHED || state == TS_FIN_WAIT))
        return tcp_srv_in_order_fin_inflight(f, seg, state, d);
    if (tcp_srv_drop_est_pure_ack(f, seg))
        return TCP_SRV_DROP;
    return tcp_srv_retrans_inflight(f, seg, d);
}

// Answer when an ACK is owed and no response is in flight. Out-of-order data
// always gets a pure duplicate ACK; otherwise, never send a bare ACK while our
// FIN is still unacknowledged.
static __always_inline enum tcp_srv_verdict tcp_srv_reply_ack(struct tcp_srv_flow *f, struct tcp_srv_rx rx,
                                                              struct tcp_srv_decision *d)
{
    f->unacked_segs = 0;
    if (!rx.ooo && f->fin_sent && f->snd_una != f->snd_nxt) {
        tcp_srv_resend_fin(f, d);
        return TCP_SRV_SEND;
    }
    tcp_srv_ack_now(f, d);
    d->stats |= TCP_SRV_S_ACKS_SENT;
    if (rx.dup_data || rx.ooo)
        d->stats |= TCP_SRV_S_DUP_ACKS_SENT;
    return TCP_SRV_SEND;
}

// Emit a single-segment fixed response when no response is in flight. If the
// frame later fails to build, tcp_srv_send_reply rolls *f back without
// committing d->stats.
static __always_inline enum tcp_srv_verdict tcp_srv_emit_resp(const struct tcp_srv_cfg *cfg, struct tcp_srv_flow *f,
                                                              const struct tcp_srv_seg *seg, struct tcp_srv_rx rx,
                                                              struct tcp_srv_decision *d)
{
    __u16 rlen = cfg->resp_bytes;
    d->seq = f->snd_nxt;
    d->ack = f->rcv_nxt;
    d->resp_len = rlen;
    d->flags = TCPF_ACK | TCPF_PSH;
    f->snd_nxt += rlen;
    f->resp_in_flight = rlen;
    f->resp_wnd_blocked = tcp_srv_peer_wnd(f, seg) < rlen;
    f->resps_sent++;
    f->unacked_segs = 0;
    d->stats |= TCP_SRV_S_RESP_SENT | TCP_SRV_S_ACKS_SENT;
    if ((seg->flags & TCPF_FIN) && rx.fin_in_order) {
        f->rcv_nxt += 1;
        d->ack = f->rcv_nxt;
        d->flags |= TCPF_FIN;
        f->state = TS_LAST_ACK;
        f->snd_nxt += 1;
        f->fin_sent = 1;
        d->stats |= TCP_SRV_S_FIN_RCVD | TCP_SRV_S_FIN_SENT;
    } else if (cfg->close_after > 0 && f->resps_sent >= cfg->close_after) {
        d->flags |= TCPF_FIN;
        f->state = TS_FIN_WAIT;
        f->snd_nxt += 1;
        f->fin_sent = 1;
        d->stats |= TCP_SRV_S_FIN_SENT;
    }
    return TCP_SRV_SEND;
}

// Active-close handling after our piggybacked FIN was sent (--tcp-close-after)
// and no response remains in flight.
static __always_inline enum tcp_srv_verdict tcp_srv_on_fin_wait(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                                                struct tcp_srv_rx rx, struct tcp_srv_decision *d)
{
    if ((seg->flags & TCPF_FIN) && rx.fin_in_order) {
        f->rcv_nxt += 1;
        f->unacked_segs = 0;
        d->stats |= TCP_SRV_S_FIN_RCVD;
        if (seg->ack == f->snd_nxt) {
            // Normal active-close completion: both FINs acked/received.
            f->state = TS_TIME_WAIT;
            d->stats |= TCP_SRV_S_CLOSED | TCP_SRV_S_ACKS_SENT;
            tcp_srv_ack_now(f, d);
            return TCP_SRV_SEND;
        }
        // Simultaneous close: peer FIN arrived before our FIN was acked.
        f->state = TS_LAST_ACK;
        tcp_srv_resend_fin(f, d);
        return TCP_SRV_SEND;
    }
    if (seg->ack == f->snd_nxt - 1 && f->snd_una != f->snd_nxt) {
        // Peer acked our response data but not our FIN: resend bare FIN+ACK.
        f->unacked_segs = 0;
        tcp_srv_resend_fin(f, d);
        return TCP_SRV_SEND;
    }
    if (!rx.need_ack)
        return TCP_SRV_DROP;
    return tcp_srv_reply_ack(f, rx, d);
}

// Response emission, FIN_WAIT, peer FIN, LAST_ACK, and the ACK the data asks for.
static __always_inline enum tcp_srv_verdict tcp_srv_after_data(const struct tcp_srv_cfg *cfg, struct tcp_srv_flow *f,
                                                               const struct tcp_srv_seg *seg, __u8 state, struct tcp_srv_rx rx,
                                                               struct tcp_srv_decision *d)
{
    if (rx.send_resp)
        return tcp_srv_emit_resp(cfg, f, seg, rx, d);
    if (state == TS_FIN_WAIT)
        return tcp_srv_on_fin_wait(f, seg, rx, d);

    if (seg->flags & TCPF_FIN) {
        if (state == TS_ESTABLISHED && rx.fin_in_order) {
            f->rcv_nxt += 1;
            f->state = TS_LAST_ACK;
            f->unacked_segs = 0;
            f->fin_sent = 1;
            d->seq = f->snd_nxt;
            f->snd_nxt += 1;
            d->ack = f->rcv_nxt;
            d->flags = TCPF_FIN | TCPF_ACK;
            d->stats |= TCP_SRV_S_FIN_RCVD | TCP_SRV_S_FIN_SENT;
            return TCP_SRV_SEND;
        }
        if (state == TS_LAST_ACK && !rx.ooo) {
            // The peer retransmitted its FIN: our FIN+ACK was lost.
            tcp_srv_resend_fin(f, d);
            return TCP_SRV_SEND;
        }
    }

    if (state == TS_LAST_ACK) {
        if (seg->ack == f->snd_nxt) {
            d->gone = TCP_SRV_GONE_CLOSED;
            return TCP_SRV_DELETE;
        }
        if (seg->ack == f->snd_nxt - 1 && !rx.need_ack) {
            // The peer acks everything but our FIN: our FIN+ACK was lost and
            // the peer (FIN_WAIT_2) probes with an ACK. Resend it.
            tcp_srv_resend_fin(f, d);
            return TCP_SRV_SEND;
        }
    }

    if (!rx.need_ack)
        return TCP_SRV_DROP;
    return tcp_srv_reply_ack(f, rx, d);
}

// A segment that is neither an RST nor a bare SYN, on an existing flow.
static __always_inline enum tcp_srv_verdict tcp_srv_on_ack(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                                           struct tcp_srv_flow *f, __u32 l4_off, const struct tcp_srv_seg *seg,
                                                           __u64 now, struct tcp_srv_decision *d)
{
    if (!(seg->flags & TCPF_ACK)) {
        d->stats |= TCP_SRV_S_UNEXPECTED;
        return TCP_SRV_DROP;
    }

    __u8 state = f->state;
    if (state == TS_SYN_RCVD && seg->ack != f->snd_nxt) {
        // Not an ACK of our SYN-ACK (RFC 9293 SYN-RECEIVED): reset without
        // modifying flow state or ts_recent.
        d->seq = seg->ack;
        d->flags = TCPF_RST;
        d->stats |= TCP_SRV_S_UNEXPECTED | TCP_SRV_S_RST_SENT;
        return TCP_SRV_SEND;
    }

    enum tcp_srv_verdict v = tcp_srv_check_ts(f, seg, now, d);
    if (v != TCP_SRV_NEXT)
        return v;

    if (state == TS_SYN_RCVD) {
        // The ACK number proves the peer saw our SYN-ACK; the segment's seq
        // may already be ahead when the handshake ACK and the first data
        // were lost (burst drops), so it is handled as data below (and
        // answered with a duplicate ACK that triggers fast retransmit).
        f->state = TS_ESTABLISHED;
        state = TS_ESTABLISHED;
        d->stats |= TCP_SRV_S_ACCEPTED;
    }
    if (seq_after(seg->ack, f->snd_nxt)) {
        // Acks something we never sent (RFC 9293 3.10.7.4): answer with our
        // unacknowledged response/FIN (or current ACK) and drop the segment.
        d->stats |= TCP_SRV_S_UNEXPECTED;
        return TCP_SRV_ABNORMAL_ACK;
    }
    // RFC 9293 3.10.7.4: ignore an old duplicate pure ACK (SEG.ACK < SND.UNA).
    if (seg->payload_len == 0 && !(seg->flags & TCPF_FIN) && seq_after(f->snd_una, seg->ack))
        return TCP_SRV_DROP;

    f->last_ns = now;
    // RFC 7323 4.3: update TS.Recent when the segment starts at or before
    // Last.ACK.sent (rcv_nxt when no unacked in-order segments are buffered).
    if (f->ts_ok && !seq_after(seg->seq, f->rcv_nxt) && f->unacked_segs == 0)
        f->ts_recent = seg->opt_tsval;

    if (state == TS_TIME_WAIT)
        return tcp_srv_on_time_wait(f, seg, d);

    tcp_srv_advance_ack(f, seg->ack);
    if (f->resp_in_flight != 0)
        return tcp_srv_on_inflight(f, seg, state, d);
    struct tcp_srv_rx rx = tcp_srv_on_data(cfg, rep, f, l4_off, seg, state, d);
    return tcp_srv_after_data(cfg, f, seg, state, rx, d);
}

// The responder's state machine for one segment (f is NULL when there is no
// flow): fills d and returns what xdp_rx_tcp_server does next. d starts
// zeroed except mss = cfg->mss and wscale = 0xFF; tcp_srv_clamp_mss only
// lowers mss.
static __always_inline enum tcp_srv_verdict tcp_srv_decide(const struct tcp_srv_cfg *cfg, const struct tcp_srv_reply *rep,
                                                           struct tcp_srv_flow *f, __u32 l4_off, const struct tcp_srv_seg *seg,
                                                           __u64 now, struct tcp_srv_decision *d)
{
    enum tcp_srv_verdict v;
    if (seg->flags & TCPF_RST) {
        v = tcp_srv_on_rst(f, seg, d);
    } else if ((seg->flags & (TCPF_SYN | TCPF_ACK)) == TCPF_SYN) {
        v = tcp_srv_on_syn(cfg, rep, f, l4_off, seg, now, d);
    } else if (!f) {
        tcp_srv_on_stray(seg, d);
        return TCP_SRV_SEND;
    } else {
        v = tcp_srv_on_ack(cfg, rep, f, l4_off, seg, now, d);
    }
    if (v == TCP_SRV_ABNORMAL_ACK && f) {
        tcp_srv_abnormal_reply(f, d);
        return TCP_SRV_SEND;
    }
    return v;
}

// Fast recycle in place while holding f->busy (a SYN_RCVD flow with
// another ISN, LAST_ACK, FIN_WAIT, or TIME_WAIT): avoids a map allocation and
// keeps updates serialized across CPUs. TIME_WAIT was already counted in
// st->closed.
static __always_inline void tcp_srv_recycle(const struct tcp_srv_cfg *cfg, struct tcp_srv_flow *f, const struct tcp_srv_seg *seg,
                                            __u64 now, __u32 iss, struct tcp_srv_decision *d)
{
    d->stats |= TCP_SRV_S_RECYCLED;
    if (f->state != TS_SYN_RCVD && f->state != TS_TIME_WAIT)
        d->stats |= TCP_SRV_S_RECYCLED_EST;
    f->state = TS_SYN_RCVD;
    f->wscale_ok = (seg->opt_ws != 0xFF);
    f->ts_ok = seg->opt_has_ts;
    f->fin_sent = 0;
    f->unacked_segs = 0;
    f->resp_in_flight = 0;
    f->iss = iss;
    f->snd_una = iss + 1;
    f->snd_nxt = iss + 1;
    f->rcv_nxt = seg->seq + 1;
    f->ts_recent = seg->opt_has_ts ? seg->opt_tsval : 0;
    f->ts_clock = (__u32)(now / 1000000ULL);
    f->req_bytes = 0;
    f->resps_sent = 0;
    f->peer_mss = tcp_srv_peer_mss(cfg, seg);
    f->peer_wscale = tcp_srv_peer_wscale(seg);
    f->resp_wnd_blocked = 0;
    f->bytes_rcvd = 0;
    f->last_ns = now;
}

// Inserts a new SYN_RCVD flow (BPF_NOEXIST) when the SYN found none, so no
// lock is held. Sets the SYN-ACK's Timestamps from the new flow's values.
// Returns 0 when the insert fails.
static __always_inline int tcp_srv_insert(const struct tcp_srv_cfg *cfg, struct tcp_srv_stats *st, struct tcp_srv_reply *rep,
                                          const struct tcp_srv_seg *seg, __u64 now, __u32 iss, struct tcp_srv_decision *d)
{
    __u8 ts_ok = seg->opt_has_ts;
    __u32 ts_recent = ts_ok ? seg->opt_tsval : 0;
    __u32 ts_clock = (__u32)(now / 1000000ULL);
    __builtin_memset(&rep->new_flow, 0, sizeof(rep->new_flow));
    rep->new_flow.state = TS_SYN_RCVD;
    rep->new_flow.wscale_ok = (seg->opt_ws != 0xFF);
    rep->new_flow.ts_ok = ts_ok;
    rep->new_flow.iss = iss;
    rep->new_flow.snd_una = iss + 1;
    rep->new_flow.snd_nxt = iss + 1;
    rep->new_flow.rcv_nxt = seg->seq + 1;
    rep->new_flow.ts_recent = ts_recent;
    rep->new_flow.ts_clock = ts_clock;
    rep->new_flow.peer_mss = tcp_srv_peer_mss(cfg, seg);
    rep->new_flow.peer_wscale = tcp_srv_peer_wscale(seg);
    rep->new_flow.last_ns = now;
    long err = bpf_map_update_elem(&tcp_srv_flow_map, &rep->key, &rep->new_flow, BPF_NOEXIST);
    if (err < 0) {
        if (err == -EEXIST)
            st->busy_drops++;
        else
            st->table_full++;
        return 0;
    }
    d->ts_ok = ts_ok;
    d->tsval = ts_clock;
    d->tsecr = ts_recent;
    return 1;
}

static __always_inline void tcp_srv_set_reply_ts(struct tcp_srv_flow *f, __u64 now, struct tcp_srv_decision *d)
{
    if (f->ts_ok && !(d->flags & TCPF_RST)) {
        d->ts_ok = 1;
        d->tsval = tcp_srv_ts_clock(f, now);
        d->tsecr = f->ts_recent;
    }
}

static __always_inline void tcp_srv_fill_reply(const struct tcp_srv_cfg *cfg, struct tcp_srv_reply *rep,
                                               const struct tcp_srv_decision *d, __u8 tagged)
{
    rep->seq = d->seq;
    rep->ack = d->ack;
    rep->tsval = d->tsval;
    rep->tsecr = d->tsecr;
    rep->mss = d->mss;
    rep->vlan_id = cfg->vlan_id;
    rep->flags = d->flags;
    if (d->syn_opts)
        rep->opt_kind = d->ts_ok ? TCP_SRV_OPT_SYN_TS : TCP_SRV_OPT_SYN;
    else
        rep->opt_kind = d->ts_ok ? TCP_SRV_OPT_TS : TCP_SRV_OPT_NONE;
    rep->wscale = d->wscale;
    rep->ip_version = cfg->ip_version;
    rep->push_vlan = (cfg->vlan_id && !tagged) ? 1 : 0;
    rep->vlan_pcp = cfg->vlan_pcp;
    rep->vlan_ad = cfg->vlan_ad;
    rep->reply_tcp_len = 0;
    rep->resp_len = d->resp_len;
}

// Applies the staged counter increments of one decision to tcp_srv_stats_map.
// Grouped branchlessly into data, connection-control, abnormal/OOO, and
// response counters so normal packets touch only their active cache line and
// the verifier checks 5 branches in total.
__noinline int tcp_srv_commit_stats(void)
{
    __u32 zero = 0;
    struct tcp_srv_stats *st = bpf_map_lookup_elem(&tcp_srv_stats_map, &zero);
    struct tcp_srv_reply *rep = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!st || !rep)
        return 0;
    __u32 m = rep->d.stats;
    if (m & TCP_SRV_S_DATA_MASK) {
        st->accepted += (m >> TCP_SRV_B_ACCEPTED) & 1;
        st->data_segs += (m >> TCP_SRV_B_DATA_SEGS) & 1;
        st->bytes_rcvd += rep->d.rx_bytes;
        st->acks_sent += (m >> TCP_SRV_B_ACKS_SENT) & 1;
    }
    if (m & TCP_SRV_S_CTRL_MASK) {
        st->syn_rcvd += (m >> TCP_SRV_B_SYN_RCVD) & 1;
        st->synack_sent += (m >> TCP_SRV_B_SYNACK_SENT) & 1;
        st->fin_rcvd += (m >> TCP_SRV_B_FIN_RCVD) & 1;
        st->fin_sent += (m >> TCP_SRV_B_FIN_SENT) & 1;
        st->closed += (m >> TCP_SRV_B_CLOSED) & 1;
        st->recycled += (m >> TCP_SRV_B_RECYCLED) & 1;
        st->recycled_est += (m >> TCP_SRV_B_RECYCLED_EST) & 1;
    }
    if (m & TCP_SRV_S_ERR_MASK) {
        st->dup_acks_sent += (m >> TCP_SRV_B_DUP_ACKS_SENT) & 1;
        st->out_of_order += (m >> TCP_SRV_B_OUT_OF_ORDER) & 1;
        st->rst_rcvd += (m >> TCP_SRV_B_RST_RCVD) & 1;
        st->stray += (m >> TCP_SRV_B_STRAY) & 1;
        st->unexpected += (m >> TCP_SRV_B_UNEXPECTED) & 1;
        st->rst_sent += (m >> TCP_SRV_B_RST_SENT) & 1;
        st->mtu_drops += (m >> TCP_SRV_B_MTU_DROPS) & 1;
        st->challenge_acks += (m >> TCP_SRV_B_CHALLENGE_ACKS) & 1;
        st->paws_drops += (m >> TCP_SRV_B_PAWS_DROPS) & 1;
        st->ts_missing += (m >> TCP_SRV_B_TS_MISSING) & 1;
    }
    if (m & TCP_SRV_S_RESP_MASK) {
        if (m & TCP_SRV_S_RESP_SENT) {
            st->responses_sent++;
            st->bytes_sent += rep->d.resp_len;
        }
        st->resp_too_large += (m >> TCP_SRV_B_RESP_TOO_LARGE) & 1;
        st->resp_retransmits += (m >> TCP_SRV_B_RESP_RETRANSMITS) & 1;
        st->resp_wnd_suppressed += (m >> TCP_SRV_B_RESP_WND_SUPPRESSED) & 1;
    }
    return 0;
}

static __always_inline void tcp_srv_flush_stats(const struct tcp_srv_reply *rep)
{
    if (rep->d.stats)
        (void)tcp_srv_commit_stats();
}

// Rewrites the frame into the reply described by tcp_srv_reply_map. Global
// function so the verifier checks the 4-stage build call chain once. Returns
// 0 on success, -1 when any reply stage fails.
__noinline int tcp_srv_build_reply(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct tcp_srv_reply *rep = bpf_map_lookup_elem(&tcp_srv_reply_map, &zero);
    if (!rep)
        return -1;
    if (tcp_srv_reply_inner(ctx) < 0)
        return -1;
    if (rep->resp_len > 0 && tcp_srv_write_payload(ctx) < 0)
        return -1;
    if (tcp_srv_reply_outer(ctx) < 0)
        return -1;
    // Called after reply helpers return to keep cumulative BPF stack <= 512.
    if (rep->outer_udp_off && rep->outer_ip_ver == 6) {
        __u32 shift = rep->push_vlan ? sizeof(struct vlan_hdr) : 0;
        if (tcp_srv_outer_udp6_lco(ctx, rep->outer_udp_off + shift, rep->l4_off + shift, rep->reply_tcp_len) < 0)
            return -1;
    }
    return 0;
}

static __always_inline __u64 tcp_srv_pending_rst(__u32 seq)
{
    return ((__u64)seq << 32) | 2;
}

// A reset races with the owner's release, never with an unlocked delete.
// If the owner advanced rcv_nxt or rolled back a reply, discard the stale
// request only if a newer matching request has not taken its place.
static __always_inline void tcp_srv_release(struct tcp_srv_flow *f, struct tcp_srv_stats *st, const struct tcp_srv_key *key)
{
    __u64 pending = __sync_val_compare_and_swap(&f->busy, 1, 0);
    if (pending == 1 || pending == 0)
        return;
    __u64 want = tcp_srv_pending_rst(f->rcv_nxt);
    if (pending != want) {
        __u64 current = __sync_val_compare_and_swap(&f->busy, pending, 0);
        if (current == pending)
            return;
        if (current != want)
            goto unlock;
    }
    __u8 state = f->state;
    long err = bpf_map_delete_elem(&tcp_srv_flow_map, key);
    if (err == 0) {
        if (state != TS_SYN_RCVD && state != TS_TIME_WAIT)
            st->reset_est++;
        return;
    }
    if (err == -ENOENT)
        return;
unlock:
    (void)__sync_lock_test_and_set(&f->busy, 0);
}

// Only the owner knows where the receive point will be after commit or
// rollback. Hand it the first contended reset without sampling rcv_nxt.
static __always_inline int tcp_srv_acquire(struct tcp_srv_flow *f, const struct tcp_srv_seg *seg, struct tcp_srv_stats *st,
                                           const struct tcp_srv_key *key)
{
    if (tcp_srv_trylock(f))
        return 1;
    if (seg->flags & TCPF_RST) {
        __u64 pending = tcp_srv_pending_rst(seg->seq);
        __u64 prev = __sync_val_compare_and_swap(&f->busy, 1, pending);
        if (prev <= 1) {
            st->rst_rcvd++;
            // If the owner already released, claim the idle entry or
            // transfer the reset to an intervening owner in one exchange.
            if (!prev && !__sync_lock_test_and_set(&f->busy, pending))
                tcp_srv_release(f, st, key);
            return 0;
        }
    }
    st->busy_drops++;
    return 0;
}

static __always_inline int tcp_srv_send_reply(struct xdp_md *ctx, const struct tcp_srv_cfg *cfg, struct tcp_srv_stats *st,
                                              struct tcp_srv_reply *rep, struct tcp_srv_flow *f, struct tcp_srv_decision *d,
                                              __u8 tagged, __u64 now)
{
    if (f)
        tcp_srv_set_reply_ts(f, now, d);
    tcp_srv_fill_reply(cfg, rep, d, tagged);
    if (tcp_srv_build_reply(ctx) < 0) {
        st->build_errors++;
        if (f) {
            // Preserve a reset published while the reply was being built.
            __builtin_memcpy(&f->state, &rep->new_flow.state, sizeof(*f) - sizeof(f->busy));
            tcp_srv_release(f, st, &rep->key);
        }
        return XDP_DROP;
    }
    tcp_srv_flush_stats(rep);
    if (f)
        tcp_srv_release(f, st, &rep->key);
    return XDP_TX;
}

static __always_inline void tcp_srv_count_gone(struct tcp_srv_stats *st, __u8 gone)
{
    if (gone == TCP_SRV_GONE_CLOSED)
        st->closed++;
    else if (gone == TCP_SRV_GONE_RESET_EST)
        st->reset_est++;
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

    __builtin_memset(&rep->key, 0, sizeof(rep->key));
    struct tcp_srv_env env = {};
    if (!tcp_srv_parse_envelope(ctx, cfg, rep, &env))
        return XDP_PASS;
    struct tcp_srv_seg seg = {};
    if (!tcp_srv_match_listen(ctx, cfg, rep, env.l4_off, &seg))
        return XDP_PASS;

    // From here on the packet is ours: never XDP_PASS (the kernel has no
    // socket on this port and would answer with RST).
    if (!tcp_srv_check_seg(ctx, rep, &env, &seg)) {
        st->bad_len++;
        return XDP_DROP;
    }

    __u64 now = bpf_ktime_get_ns();
    struct tcp_srv_flow *f = bpf_map_lookup_elem(&tcp_srv_flow_map, &rep->key);
    if (f) {
        if (!tcp_srv_acquire(f, &seg, st, &rep->key))
            return XDP_DROP;
        rep->new_flow = *f;
    }

    // f, when set, is locked from here: every exit releases it, except after
    // a delete that succeeded or found no entry.
    __builtin_memset(&rep->d, 0, sizeof(rep->d));
    rep->d.mss = cfg->mss;
    rep->d.wscale = 0xFF;
    enum tcp_srv_verdict v = tcp_srv_decide(cfg, rep, f, env.l4_off, &seg, now, &rep->d);
    if (v == TCP_SRV_NEW_ISN) {
        __u32 iss = bpf_get_prandom_u32();
        if (f)
            tcp_srv_recycle(cfg, f, &seg, now, iss, &rep->d);
        else if (!tcp_srv_insert(cfg, st, rep, &seg, now, iss, &rep->d))
            goto drop;
        tcp_srv_synack(&rep->d, iss, seg.seq + 1, seg.opt_ws != 0xFF);
        v = TCP_SRV_SEND;
    }
    if (v == TCP_SRV_DELETE) {
        long err = bpf_map_delete_elem(&tcp_srv_flow_map, &rep->key);
        if (err == 0)
            tcp_srv_count_gone(st, rep->d.gone);
        else if (err < 0 && err != -ENOENT)
            goto drop; // entry still in map: release lock
        tcp_srv_flush_stats(rep);
        // Leave f->busy set (delete poisoning) until LRU reuse overwrites the slot.
        return XDP_DROP;
    }
    if (v != TCP_SRV_SEND)
        goto drop;

    return tcp_srv_send_reply(ctx, cfg, st, rep, f, &rep->d, env.tagged, now);

drop:
    tcp_srv_flush_stats(rep);
    if (f)
        tcp_srv_release(f, st, &rep->key);
    return XDP_DROP;
}

#endif // XDP_TCP_SERVER_H

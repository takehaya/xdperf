#ifndef XDP_TCP_TEMPLATE_RX_H
#define XDP_TCP_TEMPLATE_RX_H

#include "xdp_tcp_decap.h"
#include "xdp_mixed_rx_stats.h"

// Keep state-machine spills off the RX parser's nested tunnel call stack.
struct tcp_rx_decision {
    struct tcp_rx_info in;
    struct tcp_rx_timestamp ts;
    struct tcp_rx_resp resp;
    struct tcp_tx_extra extra;
};
static __noinline void tcp_rx_decide_mixed(struct tcp_flow *f, struct tcp_stats *st, const struct tcp_template *t,
                                           struct tcp_rx_decision *d, int timestamps)
{
    __u8 until_fin = mixed_has_exchange ? t->cfg.until_fin : 0;
    tcp_rx_update(f, st, &d->in, t->cfg.mss, until_fin, bpf_ktime_get_ns(), &d->resp, &d->ts, &d->extra, timestamps, 1);
}

// Returns 1 with *idx set to the index of the flow that dport selects (with 2D
// RX, dport and the inner destination address), or 0 when it selects no flow.
// *idx may be written in both cases.
static __always_inline int tcp_rx_mixed_resolve_flow(const struct tcp_cfg *global, const struct tcp_inner_packet *inner,
                                                     __u16 dport, __u32 *idx)
{
    if (mixed_has_2d_rx) {
        *idx = tcp_rx_resolve_2d(dport, inner->dst[0], inner->dst[1], inner->dst[2], inner->dst[3]);
        if (*idx >= MAX_TCP_FLOWS)
            return 0;
    } else {
        if (dport < global->port_base)
            return 0;
        *idx = dport - global->port_base;
        if (*idx >= global->flow_count || *idx >= MAX_TCP_FLOWS)
            return 0;
    }
    return 1;
}

// Returns 1 when the segment comes from template t's peer (IP version, source
// port and address) to flow f's address: the flow's own source IP when it has
// one, else the template's. Returns 0 otherwise, including when f->src_ip_id
// has no tcp_src_ip_map entry.
static __always_inline int tcp_rx_mixed_tuple_matches(const struct tcp_flow *f, const struct tcp_template *t,
                                                      const struct tcp_inner_packet *inner, const struct tcphdr *th)
{
    if (inner->version != t->cfg.ip_version || bpf_ntohs(th->source) != t->cfg.dst_port)
        return 0;
    const __u32 *expected_dst = t->cfg.src_ip;
    if (f->src_ip_id) {
        __u32 sid = f->src_ip_id;
        const struct tcp_src_ip *sip = bpf_map_lookup_elem(&tcp_src_ip_map, &sid);
        if (!sip)
            return 0;
        expected_dst = sip->addr;
    }
#pragma unroll
    for (int i = 0; i < 4; i++) {
        if (inner->src[i] != t->cfg.dst_ip[i] || inner->dst[i] != expected_dst[i])
            return 0;
    }
    return 1;
}

static __always_inline int tcp_rx_synack_has_options(const struct tcp_rx_info *in)
{
    return (in->flags & (TCPF_SYN | TCPF_ACK)) == (TCPF_SYN | TCPF_ACK) && in->doff > 5;
}

// Reads the SYN-ACK's window scale and MSS into d->in, then lowers a nonzero
// MSS by the option bytes each data segment carries, to no less than 1. Runs
// after tcp_parse_timestamp: d->ts.has_timestamp adds the 12 timestamp bytes.
static __always_inline void tcp_rx_mixed_syn_opts(struct xdp_md *ctx, const struct tcp_template *t, __u32 l4,
                                                  struct tcp_rx_decision *d, const int extended)
{
    tcp_parse_syn_opts(ctx, l4, d->in.doff, &d->in.wscale, &d->in.mss);
    __u32 option_bytes = t->data_len;
    if (extended && mixed_has_timestamps && t->timestamps && d->ts.has_timestamp)
        option_bytes += 12;
    if (d->in.mss)
        d->in.mss = d->in.mss > option_bytes ? d->in.mss - option_bytes : 1;
}

// Builds the reply act in the frame and counts it in st and f. Returns XDP_TX,
// or XDP_DROP after counting a build error.
static __always_inline int tcp_rx_mixed_reply(struct xdp_md *ctx, struct tcp_template *t, struct tcp_cpu_state *cs,
                                              struct tcp_stats *st, struct tcp_flow *f, const struct tcp_tx_action *act,
                                              struct tcp_rx_decision *d, const int extended)
{
    int built;
    if (extended)
        built = tcp_template_build_ext(ctx, t, cs, act, &d->extra);
    else
        built = tcp_template_build(ctx, t, cs, act, &d->extra.ip_id);
    if (built >= 0)
        built = tcp_template_finish(ctx, t, act, &d->extra);
    if (built < 0) {
        st->build_errors++;
        return XDP_DROP;
    }
    if (d->resp.flags == TCPF_ACK)
        st->acks_sent++;
    __sync_fetch_and_add(&f->rx_replies, 1);
    st->rx_replies++;
    return XDP_TX;
}

// Tail-calls the packet receiver (mixed_progs slot 3) for a frame with an
// outer UDP header when the run also receives packets (mixed_cfg.receive).
// Returns when it does not tail-call or the tail call fails. Stays
// __always_inline: mixed_rx.go expects this tail call in tcp_rx_mixed_run.
static __always_inline void tcp_rx_mixed_tail_call_packet_rx(struct xdp_md *ctx, const struct tcp_inner_packet *inner,
                                                             const __u32 *zero)
{
    if (inner->outer_udp) {
        struct mixed_cfg *mix = bpf_map_lookup_elem(&mixed_cfg_map, zero);
        if (mix && mix->receive)
            bpf_tail_call(ctx, &mixed_progs, 3);
    }
}

// pkg/coreelf/mixed_rx.go patches this function's compiled code at load time
// and finds its branches by the source line LLVM records for each. Keep
// "if (!parsed)", the TCP header length check, the tcp_parse_timestamp() test
// and "if (inner.neighbor)" (in the extended program, the first test after
// unmatched:) as statements here, text unchanged, comments above them and not
// after: moved into a helper, even verbatim, a branch takes the caller's line.
// Keep exactly one bpf_tail_call, inlined here. Object comparison misses a
// break; go test -run TestMixedRX ./pkg/coreelf/ after make bpf-gen catches it.
static __always_inline int tcp_rx_mixed_run(struct xdp_md *ctx, const int extended)
{
    __u32 zero = 0;
    struct tcp_cfg *global = bpf_map_lookup_elem(&tcp_cfg_map, &zero);
    struct tcp_stats *st = bpf_map_lookup_elem(&tcp_stats_map, &zero);
    struct tcp_cpu_state *cs = bpf_map_lookup_elem(&tcp_cpu_state_map, &zero);
    if (!global || !st || !cs)
        return XDP_PASS;
    void *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct tcp_inner_packet inner = {0};
    int parsed = tcp_find_inner(ctx, &inner);
    if (parsed == 2)
        parsed = tcp_find_inner_extended(ctx, &inner);
    if (!parsed)
        goto unmatched;
    __u32 l4 = inner.l4, ip_end = inner.ip_end;
    if (l4 > 236)
        goto unmatched;
    struct tcphdr *th = data + l4;
    if ((void *)(th + 1) > end)
        goto unmatched;
    __u16 dport = bpf_ntohs(th->dest);
    __u32 idx;
    if (!tcp_rx_mixed_resolve_flow(global, &inner, dport, &idx))
        goto unmatched;
    struct tcp_flow *f = bpf_map_lookup_elem(&tcp_flow_map, &idx);
    if (!f)
        goto unmatched;
    __u32 group = f->template_id;
    struct tcp_template *t = bpf_map_lookup_elem(&tcp_template_map, &group);
    if (!t || !tcp_rx_mixed_tuple_matches(f, t, &inner, th))
        goto unmatched;
    __u32 hl = th->doff * 4;
    if (hl < 20 || ip_end < l4 + hl || ip_end > inner.limit)
        return XDP_DROP;
    struct tcp_rx_decision d = {.in = {.seq = bpf_ntohl(th->seq),
                                       .ack = bpf_ntohl(th->ack_seq),
                                       .payload_len = ip_end - l4 - hl,
                                       .win = bpf_ntohs(th->window),
                                       .dport = dport,
                                       .doff = th->doff,
                                       .flags = ((__u8 *)th)[13],
                                       .wscale = 0xff}};
    if (extended && mixed_has_timestamps && t->timestamps && tcp_parse_timestamp(ctx, l4, d.in.doff, &d.ts) < 0)
        return XDP_DROP;
    if (tcp_rx_synack_has_options(&d.in))
        tcp_rx_mixed_syn_opts(ctx, t, l4, &d, extended);
    __sync_fetch_and_add(&f->rx_pkts, 1);
    tcp_rx_decide_mixed(f, st, t, &d, extended && mixed_has_timestamps && t->timestamps);
    if (!d.resp.flags)
        return XDP_DROP;
    struct tcp_tx_action act = {
        .seq = d.resp.seq, .ack = d.resp.ack, .flags = d.resp.flags, .src_port = dport, .src_ip_id = f->src_ip_id};
    bpf_spin_lock(&f->lock);
    act.ip_id = f->ip_id++;
    bpf_spin_unlock(&f->lock);
    return tcp_rx_mixed_reply(ctx, t, cs, st, f, &act, &d, extended);
unmatched:
    if (!extended)
        mixed_rx_unmatched(ctx);
    if (inner.neighbor)
        return XDP_PASS;
    tcp_rx_mixed_tail_call_packet_rx(ctx, &inner, &zero);
    return XDP_PASS;
}
SEC("xdp")
int xdp_rx_tcp_mixed(struct xdp_md *ctx)
{
    return tcp_rx_mixed_run(ctx, 0);
}
SEC("xdp")
int xdp_rx_tcp_mixed_ext(struct xdp_md *ctx)
{
    return tcp_rx_mixed_run(ctx, 1);
}
#endif

#ifndef XDP_TCP_TEMPLATE_EXT_H
#define XDP_TCP_TEMPLATE_EXT_H

#include "xdp_tcp_encap.h"
#include "xdp_tcp_payload.h"
#include "xdp_tcp_template.h"

// Sets *payload_sum to the folded 16-bit sum of the a->len pattern bytes that
// the segment carries from extra->stream_offset on. Leaves it unchanged
// without payload patterns (mixed_has_payload), without payload, or for a
// pattern of period 0. Returns -1 when the pattern lookup or the sum fails.
static __always_inline int tcp_template_pattern_sum(const struct tcp_template *t, const struct tcp_tx_action *a,
                                                    const struct tcp_tx_extra *extra, __u32 *payload_sum)
{
    if (mixed_has_payload && a->len) {
        __u32 id = t->payload_id;
        const struct tcp_payload *p = bpf_map_lookup_elem(&tcp_payload_map, &id);
        if (!p)
            return -1;
        if (p->period) {
            int result = tcp_payload_sum(a->len, extra->stream_offset, p);
            if (result < 0)
                return -1;
            *payload_sum = result;
        }
    }
    return 0;
}

// When the segment carries timestamps (tslen), fills TSval and TSecr into ts,
// the option whose first four bytes (NOP, NOP, kind 8, length 10) the caller
// has set, stores it after the fixed TCP header and sets *ts_sum to the
// unfolded sum of its 16-bit words.
static __always_inline int tcp_template_store_ts(struct xdp_md *ctx, const struct tcp_tx_extra *extra, __u8 *ts, __u32 l4,
                                                 __u32 tslen, __u32 *ts_sum)
{
    if (!mixed_has_timestamps || !tslen)
        return 0;
    put_be32(ts + 4, extra->tsval);
    put_be32(ts + 8, extra->tsecr);
    __u64 sum = 0;
    SUM16_BUF(sum, ts, 12);
    *ts_sum = sum;
    if (bpf_xdp_store_bytes(ctx, l4 + 20, ts, 12) < 0)
        return -1;
    return 0;
}

// Copies len bytes of the template's options to op in 4-byte words.
static __always_inline int tcp_template_copy_option_words(__u8 *op, void *end, const __u8 *options, __u32 len)
{
#pragma unroll
    for (int i = 0; i < 40; i += 4) {
        if (i < len) {
            if ((void *)(op + i + 4) > end)
                return -1;
            __builtin_memcpy(op + i, options + i, 4);
        }
    }
    return 0;
}

// Build mixed TCP frames with optional timestamps and payload patterns.
__noinline int tcp_template_build_ext(struct xdp_md *ctx, const struct tcp_template *t, struct tcp_cpu_state *cs,
                                      const struct tcp_tx_action *a, struct tcp_tx_extra *extra)
{
    if (!t || !cs || !a || !extra)
        return -1;
    const struct tcp_cfg *cfg = &t->cfg;
    const struct tcp_src_ip *sip = NULL;
    __u32 pseudo_sum = cfg->pseudo_sum;
    if (a->src_ip_id) {
        __u32 sid = a->src_ip_id;
        sip = bpf_map_lookup_elem(&tcp_src_ip_map, &sid);
        if (!sip)
            return -1;
        pseudo_sum = sip->pseudo_sum;
    }
    __u32 l3 = cfg->l3_off, l4 = cfg->l4_off;
    __u32 opts = (a->flags & TCPF_SYN) ? t->syn_len : t->data_len;
    if (l3 > 216 || l4 > 236 || opts > 40 || (opts & 3))
        return -1;
    __u32 staticopts = opts;
    __u32 tslen = 0;
    if (mixed_has_timestamps && t->timestamps && extra->timestamps) {
        tslen = 12;
        opts += tslen;
        if (opts > 40)
            return -1;
    }
    __u32 tcp_len = 20 + opts + a->len;
    __u32 target = l4 + tcp_len;
    if (target > MAX_PACKET_SIZE)
        return -1;
    // Discard recycled packet data, including all previous TCP options.
    __u32 old = (void *)(long)ctx->data_end - (void *)(long)ctx->data;
    asm volatile("" : "+r"(old));
    if (bpf_xdp_adjust_tail(ctx, (int)(l4 + 20) - (int)old) < 0)
        return -1;
    if (target != l4 + 20 && bpf_xdp_adjust_tail(ctx, (int)(opts + a->len)) < 0)
        return -1;

    if (tcp_template_copy_prefix(ctx, t, l4) < 0)
        return -1;
    __u32 payload_sum = 0;
    if (tcp_template_pattern_sum(t, a, extra, &payload_sum) < 0)
        return -1;
    __u8 ts[12] = {1, 1, 8, 10};
    __u32 ts_sum = 0;
    if (tcp_template_store_ts(ctx, extra, ts, l4, tslen, &ts_sum) < 0)
        return -1;
    __u8 th[20] = {0};
    __builtin_memcpy(th, t->tcp_header, 20);
    const __u8 *options = (a->flags & TCPF_SYN) ? t->syn_options : t->data_options;
    put_be16(th, a->src_port);
    put_be16(th + 2, cfg->dst_port);
    put_be32(th + 4, a->seq);
    put_be32(th + 8, a->ack);
    th[12] = (th[12] & 0x0e) | (((20 + opts) / 4) << 4); // NS is ECN-owned
    th[13] = a->flags;
    put_be16(th + 14, 65535);
    th[16] = th[17] = 0;
    __u64 sum = pseudo_sum + IPPROTO_TCP + tcp_len + payload_sum + ts_sum;
    SUM16_BUF(sum, th, 20);
    sum += (a->flags & TCPF_SYN) ? t->syn_sum : t->data_sum;
    put_be16(th + 16, tcp_csum_fold(sum));
    if (bpf_xdp_store_bytes(ctx, l4, th, 20) < 0)
        return -1;
    __u8 *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    // Older verifiers lose the narrowed u16 l4 range across helper calls.
    // Validated offsets are <= 268; retain that bound at the packet access.
    __u32 option_offset = l4 + 20 + tslen;
    asm volatile("" : "+r"(option_offset));
    option_offset &= 511;
    __u8 *op = data + option_offset;
    if (tcp_template_copy_option_words(op, end, options, staticopts) < 0)
        return -1;
    __u8 ih[40];
    return tcp_template_store_ip(ctx, t, cs, a, sip, ih, l3, tcp_len, &extra->ip_id);
}

// Run envelope fixups after releasing the builder's stack frame. Keep the
// exact shared/per-flow IPv4 ID selected by the builder in optional state.
static __always_inline int tcp_template_finish(struct xdp_md *ctx, const struct tcp_template *t, const struct tcp_tx_action *a,
                                               const struct tcp_tx_extra *extra)
{
    if (mixed_max_lengths == 0)
        return 0;
    __u32 options = (a->flags & TCPF_SYN) ? t->syn_len : t->data_len;
    if (mixed_has_timestamps && extra->timestamps)
        options += 12;
    __u64 packed_id = ((__u64)a->src_ip_id << 16) | (__u64)extra->ip_id;
    return tcp_encap_patch(ctx, t, 20 + options + a->len, (__u32)a->src_port - t->cfg.port_base, packed_id);
}
#endif

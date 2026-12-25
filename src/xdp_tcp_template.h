#ifndef XDP_TCP_TEMPLATE_H
#define XDP_TCP_TEMPLATE_H

#include "xdp_tcp_encap.h"

// Copies the template's headers in front of the TCP header into the frame, in
// 8-byte words up to l4 rounded up, so the last word can reach 7 bytes into the
// TCP header. The builders run it before they store the IP and TCP headers.
static __always_inline int tcp_template_copy_prefix(struct xdp_md *ctx, const struct tcp_template *t, __u32 l4)
{
    __u8 *prefix_data = (void *)(long)ctx->data;
    void *prefix_end = (void *)(long)ctx->data_end;
#pragma unroll
    for (int i = 0; i < 256; i += 8) {
        if (i < l4) {
            if ((void *)(prefix_data + i + 8) > prefix_end)
                return -1;
            __builtin_memcpy(prefix_data + i, t->prefix + i, 8);
        }
    }
    return 0;
}

// Writes the inner IP header of a TCP segment of tcp_len bytes at l3, the
// caller's checked cfg->l3_off (<= 216, so the 40-byte copy stays inside
// prefix). ih (40 bytes) holds the template's header while it is patched: the
// source address override, cleared ECN bits and the length, plus the ID and
// the header checksum for IPv4. The ID is cs->ip_id, post-incremented, when
// the template shares IDs, else a->ip_id. It goes to *selected_ip_id for both
// IP versions: an outer IPv4 header takes a shared ID even when the inner
// header is IPv6.
static __always_inline int tcp_template_store_ip(struct xdp_md *ctx, const struct tcp_template *t, struct tcp_cpu_state *cs,
                                                 const struct tcp_tx_action *a, const struct tcp_src_ip *sip, __u8 *ih, __u32 l3,
                                                 __u32 tcp_len, __u16 *selected_ip_id)
{
    const struct tcp_cfg *cfg = &t->cfg;
    // Variable offsets address the map, never a stack array.
    __u32 ip_offset = l3;
    asm volatile("" : "+r"(ip_offset));
    ip_offset &= 255;
    __builtin_memcpy(ih, t->prefix + ip_offset, 40);
    __u16 ip_id = cfg->ip_id_shared ? (__u16)cs->ip_id++ : a->ip_id;
    *selected_ip_id = ip_id;
    if (cfg->ip_version == 4) {
        if (sip)
            __builtin_memcpy(ih + 12, &sip->addr[0], 4);
        ih[1] &= 0xfc;
        put_be16(ih + 2, 20 + tcp_len);
        put_be16(ih + 4, ip_id);
        ih[10] = ih[11] = 0;
        __u64 isum = 0;
        SUM16_BUF(isum, ih, 20);
        put_be16(ih + 10, tcp_csum_fold(isum));
        if (bpf_xdp_store_bytes(ctx, l3, ih, 20) < 0)
            return -1;
    } else {
        if (sip)
            __builtin_memcpy(ih + 8, sip->addr, 16);
        ih[1] &= 0xcf;
        put_be16(ih + 4, tcp_len);
        if (bpf_xdp_store_bytes(ctx, l3, ih, 40) < 0)
            return -1;
    }
    return 0;
}

// Build mixed TCP frames from templates with an all-zero payload.
static __noinline int tcp_template_build(struct xdp_md *ctx, const struct tcp_template *t, struct tcp_cpu_state *cs,
                                         const struct tcp_tx_action *a, __u16 *selected_ip_id)
{
    if (!t)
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
    __u64 sum = pseudo_sum + IPPROTO_TCP + tcp_len;
    SUM16_BUF(sum, th, 20);
    sum += (a->flags & TCPF_SYN) ? t->syn_sum : t->data_sum;
    put_be16(th + 16, tcp_csum_fold(sum));
    if (bpf_xdp_store_bytes(ctx, l4, th, 20) < 0)
        return -1;
    __u8 *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    // Older verifiers lose the narrowed u16 l4 range across helper calls.
    // Validated offsets are <= 256; retain that bound at the packet access.
    __u32 option_offset = l4 + 20;
    asm volatile("" : "+r"(option_offset));
    option_offset &= 511;
    __u8 *op = data + option_offset;
#pragma unroll
    for (int i = 0; i < 40; i++) {
        if (i < opts) {
            if ((void *)(op + i + 1) > end)
                return -1;
            op[i] = options[i];
        }
    }
    __u8 ih[40];
    return tcp_template_store_ip(ctx, t, cs, a, sip, ih, l3, tcp_len, selected_ip_id);
}
#endif

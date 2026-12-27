#ifndef XDP_TCP_ENCAP_H
#define XDP_TCP_ENCAP_H

// Separate from the base collection's frozen rodata. The host specializes only
// builders; RX parsing still accepts asymmetric return paths.
const volatile __u32 mixed_max_lengths SEC(".rodata.mixed") = 8;
const volatile __u32 mixed_max_outer_ips SEC(".rodata.mixed") = 4;
const volatile __u32 mixed_max_udps SEC(".rodata.mixed") = 4;
const volatile __u32 mixed_has_lco SEC(".rodata.mixed") = 1;

// Writes each length field of the template: its constant plus tcp_len.
static __always_inline int tcp_encap_lengths(__u8 *data, void *end, const struct tcp_template *t, __u32 tcp_len, __u32 max_lengths)
{
#pragma unroll
    for (int i = 0; i < 8; i++) {
        if (i < max_lengths && i < t->length_count) {
            __u32 off = t->lengths[i].offset;
            __u32 value = t->lengths[i].constant + tcp_len;
            if (off > 254 || value > 65535 || (void *)(data + off + 2) > end)
                return -1;
            put_be16(data + off, value);
        }
    }
    return 0;
}

// The flow argument is the TCP source port offset. Grid entries sharing
// that port also share the outer UDP source port.
static __always_inline int tcp_encap_entropy(__u8 *data, void *end, const struct tcp_template *t, __u32 flow)
{
    __u32 entropy = t->entropy_offset;
    if (t->entropy_count) {
        if (entropy > 248 || (void *)(data + entropy + 8) > end)
            return -1;
        put_be16(data + entropy, t->entropy_base + flow % t->entropy_count);
    }
    return 0;
}

// Patches outer IP header i, loaded into ih: clears the ECN bits and, for
// IPv4, sets the shared IP ID when the template shares it and recomputes the
// header checksum.
static __always_inline void tcp_encap_outer_ip(const struct tcp_template *t, int i, __u8 *ih, __u16 ip_id)
{
    if (t->outer_ips[i].version == 4) {
        ih[1] &= 0xfc;
        if (t->cfg.ip_id_shared)
            put_be16(ih + 4, ip_id);
        ih[10] = ih[11] = 0;
        __u64 sum = 0;
        SUM16_BUF(sum, ih, 20);
        put_be16(ih + 10, tcp_csum_fold(sum));
    } else {
        ih[1] &= 0xcf;
    }
}

// The inner TCP segment's share of an outer UDP checksum, byte-swapped when
// the segment starts at an odd offset from the UDP header.
static __always_inline __u16 tcp_encap_inner_sum(__u32 inner_pseudo, __u32 tcp_len, __u32 odd)
{
    // A valid inner TCP segment sums to the complement of its
    // pseudo header. This remains true for odd payload lengths.
    __u16 inner = tcp_csum_fold(inner_pseudo + IPPROTO_TCP + tcp_len);
    if (odd)
        inner = (inner >> 8) | (inner << 8);
    return inner;
}

// Adds the frame's bytes from off to l4, as big-endian 16-bit words, to *sum.
static __always_inline int tcp_encap_sum_headers(__u8 *data, void *end, __u32 off, __u32 l4, __u64 *sum)
{
#pragma unroll
    for (int j = 0; j < 256; j += 2) {
        if (j < l4 - off) {
            __u32 at = off + j;
            if (at > 255 || (void *)(data + at + 1) > end)
                return -1;
            __u16 word = (__u16)data[at] << 8;
            if (j + 1 < l4 - off) {
                if ((void *)(data + at + 2) > end)
                    return -1;
                word |= data[at + 1];
            }
            *sum += word;
        }
    }
    return 0;
}

// Zeroes the checksum of each outer UDP header and fills it in for the headers
// in local checksum offload mode. An LCO checksum covers every byte from its
// UDP header to l4, so the length, entropy and outer IP fixups must be written
// before this runs.
static __always_inline int tcp_encap_udp_checksums(__u8 *data, void *end, const struct tcp_template *t, __u32 tcp_len,
                                                   __u32 inner_pseudo, __u32 max_udps, __u32 has_lco)
{
    // Innermost UDP first: outer UDP includes the already final inner checksum.
#pragma unroll
    for (int i = 3; i >= 0; i--) {
        if (i < max_udps && i < t->udp_count) {
            __u32 off = t->udps[i].offset;
            __u32 l4 = t->cfg.l4_off;
            if (off > 248 || l4 > 236 || l4 < off + 8 || (void *)(data + off + 8) > end)
                return -1;
            data[off + 6] = data[off + 7] = 0;
            if (has_lco && t->udps[i].mode) {
                __u32 udp_len = l4 - off + tcp_len;
                __u64 sum = t->udps[i].pseudo_sum + IPPROTO_UDP + udp_len;
                sum += tcp_encap_inner_sum(inner_pseudo, tcp_len, (l4 - off) & 1);
                if (tcp_encap_sum_headers(data, end, off, l4, &sum) < 0)
                    return -1;
                __u16 check = tcp_csum_fold(sum);
                put_be16(data + off + 6, check ? check : 0xffff);
            }
        }
    }
    return 0;
}

// Outer headers use a validated fixup table, independent of tunnel protocol.
// A global function, so the verifier checks the unrolled fixups once instead of
// once per caller state: 15k-37k fewer RX instructions on 6.1 with nested
// outer headers. The verifier treats t as memory that may be NULL.
__noinline int tcp_encap_patch(struct xdp_md *ctx, const struct tcp_template *t, __u32 tcp_len, __u32 flow, __u64 packed_id)
{
    if (!t)
        return -1;
    __u16 ip_id = (__u16)(packed_id & 0xffff);
    __u32 src_ip_id = (__u32)(packed_id >> 16);
    __u32 inner_pseudo = t->cfg.pseudo_sum;
    if (src_ip_id) {
        const struct tcp_src_ip *sip = bpf_map_lookup_elem(&tcp_src_ip_map, &src_ip_id);
        if (!sip)
            return -1;
        inner_pseudo = sip->pseudo_sum;
    }
    __u8 *data = (void *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    if (t->length_count > 8 || t->outer_ip_count > 4 || t->udp_count > 4)
        return -1;
    // Read each frozen bound once, outside the unrolled loop that tests it,
    // here or in the helper it goes to. Repeating volatile loads in an unrolled
    // loop leaves unnecessary map reads even after verifier pruning.
    const __u32 max_lengths = mixed_max_lengths;
    if (tcp_encap_lengths(data, end, t, tcp_len, max_lengths) < 0)
        return -1;
    if (tcp_encap_entropy(data, end, t, flow) < 0)
        return -1;
    const __u32 max_outer_ips = mixed_max_outer_ips;
#pragma unroll
    for (int i = 0; i < 4; i++) {
        if (i < max_outer_ips && i < t->outer_ip_count) {
            __u32 off = t->outer_ips[i].offset;
            if (off > 216)
                return -1;
            __u8 ih[20];
            if (bpf_xdp_load_bytes(ctx, off, ih, 20) < 0)
                return -1;
            tcp_encap_outer_ip(t, i, ih, ip_id);
            if (bpf_xdp_store_bytes(ctx, off, ih, 20) < 0)
                return -1;
        }
    }
    data = (void *)(long)ctx->data;
    end = (void *)(long)ctx->data_end;
    const __u32 max_udps = mixed_max_udps;
    const __u32 has_lco = mixed_has_lco;
    return tcp_encap_udp_checksums(data, end, t, tcp_len, inner_pseudo, max_udps, has_lco);
}
#endif

// SPDX-License-Identifier: GPL-2.0
// Receiver of "xdperf check timing": records the arrival time of IPv4/UDP packets to one
// destination port, then drops them. Everything else (SSH, ARP, ...) passes.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Must match coreelf.MaxGapRecords.
#define MAX_GAP_RECORDS (1 << 22)

volatile const __u16 port = 5678;
volatile const __u32 record = 1;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, MAX_GAP_RECORDS);
    __type(key, __u32);
    __type(value, __u64);
} gap_stamps SEC(".maps");

// 0: next record, 1: packets without a hardware timestamp
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} gap_counters SEC(".maps");

extern int bpf_xdp_metadata_rx_timestamp(const struct xdp_md *ctx, __u64 *timestamp) __ksym;

static __always_inline int wanted(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct iphdr *ip = (void *)(eth + 1);
    struct udphdr *udp = (void *)(ip + 1);
    return (void *)(udp + 1) <= end && eth->h_proto == bpf_htons(ETH_P_IP) && ip->ihl == 5 && ip->protocol == IPPROTO_UDP &&
           udp->dest == bpf_htons(port);
}

static __always_inline int store(__u64 ts)
{
    __u32 k = 0;
    __u64 *n = bpf_map_lookup_elem(&gap_counters, &k);
    if (!n)
        return XDP_DROP;
    __u64 i = __sync_fetch_and_add(n, 1);
    if (i < MAX_GAP_RECORDS) {
        k = i;
        __u64 *slot = bpf_map_lookup_elem(&gap_stamps, &k);
        if (slot)
            *slot = ts;
    }
    return XDP_DROP;
}

// Needs a device-bound load: the driver supplies the NIC timestamp.
SEC("xdp")
int xdp_gap_hw(struct xdp_md *ctx)
{
    __u64 ts = 0;
    if (!wanted(ctx))
        return XDP_PASS;
    if (!record)
        return XDP_DROP;
    if (bpf_xdp_metadata_rx_timestamp(ctx, &ts) || !ts) {
        __u32 k = 1;
        __u64 *bad = bpf_map_lookup_elem(&gap_counters, &k);
        if (bad)
            __sync_fetch_and_add(bad, 1);
        return XDP_DROP;
    }
    return store(ts);
}

SEC("xdp")
int xdp_gap_sw(struct xdp_md *ctx)
{
    if (!wanted(ctx))
        return XDP_PASS;
    return record ? store(bpf_ktime_get_ns()) : XDP_DROP;
}

char _license[] SEC("license") = "GPL";

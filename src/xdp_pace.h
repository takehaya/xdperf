#ifndef XDP_PACE_H
#define XDP_PACE_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "xdp_packet.h"

// Timed transmission in front of xdp_tx. The host precomputes the gap that
// follows each packet, like diffs precompute its contents, so a new traffic
// pattern needs no BPF change. Iterations before the next departure return
// XDP_DROP: live frames recycle the page and nothing reaches the device.
//
// Schedule times are picoseconds relative to start_ns. Integer nanoseconds
// would make 3 Mpps (333.3 ns) drift by 0.1%. u64 wraps after 213 days.

// Must match coreelf.MaxPaceGaps.
#define MAX_PACE_GAPS 131072

struct pace_cfg {
    __u64 start_ns; // CLOCK_MONOTONIC time of schedule zero, shared by workers
    __u32 limited;  // 1 = stop after pace_state.remaining packets
    __u32 shift;    // 1 = move the schedule after a stall instead of catching up
};

struct pace_state {
    __u64 next_ps;     // Next departure
    __u64 remaining;   // Packets left (used when limited)
    __u64 sent;        // Packets released by the gate
    __u64 late_sum_ns; // Sum of (release time - scheduled time), stays at the maximum once reached
    __u64 late_max_ns;
    __u32 idx;   // Current entry of pace_gap_map
    __u32 count; // Valid entries of pace_gap_map
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pace_cfg);
} pace_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pace_state);
} pace_state_map SEC(".maps");

// Gap in picoseconds after each packet of this worker. Resized at load.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} pace_gap_map SEC(".maps");

// Index 0: xdp_tx. Separate from xdp_progs so max-speed runs are unchanged.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} pace_progs SEC(".maps");

SEC("xdp")
int xdp_tx_paced(struct xdp_md *ctx)
{
    __u32 zero = 0;
    struct pace_cfg *cfg = bpf_map_lookup_elem(&pace_cfg_map, &zero);
    struct pace_state *st = bpf_map_lookup_elem(&pace_state_map, &zero);
    if (!cfg || !st)
        return XDP_ABORTED;
    if (cfg->limited && !st->remaining)
        return XDP_DROP;

    __u64 now = bpf_ktime_get_ns();
    if (now < cfg->start_ns)
        return XDP_DROP;
    __u64 now_ps = (now - cfg->start_ns) * 1000;
    if (now_ps < st->next_ps)
        return XDP_DROP;

    __u32 idx = st->idx;
    __u64 *gap = bpf_map_lookup_elem(&pace_gap_map, &idx);
    if (!gap)
        return XDP_ABORTED;

    // Nanoseconds: a worker that cannot keep up gets later with every packet,
    // and a sum in picoseconds would wrap within seconds.
    __u64 late = (now_ps - st->next_ps) / 1000;
    __u64 sum = st->late_sum_ns + late;
    st->late_sum_ns = sum < late ? ~0ULL : sum;
    if (late > st->late_max_ns)
        st->late_max_ns = late;

    // Advance from the scheduled time, not from now, so lateness does not
    // accumulate and the average rate holds.
    __u64 next = st->next_ps + *gap;
    if (cfg->shift && next < now_ps)
        next = now_ps + *gap;
    st->next_ps = next;
    st->idx = idx + 1 >= st->count ? 0 : idx + 1;
    st->sent++;
    if (st->remaining)
        st->remaining--;

    bpf_tail_call(ctx, &pace_progs, 0);
    return XDP_ABORTED;
}

#endif // XDP_PACE_H

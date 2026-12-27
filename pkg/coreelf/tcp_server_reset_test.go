package coreelf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// BPF_PROG_RUN cannot pause a flow owner or reset sender between atomics.
// Run the same helpers on the host with scripted stores and a map delete stub.
func TestTCPServerResetHandoff(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc required for host TCP responder test")
	}
	src, err := os.ReadFile("../../src/xdp_tcp_server.h")
	if err != nil {
		t.Fatal(err)
	}
	var code strings.Builder
	code.WriteString(`
#include <assert.h>
#include <errno.h>
#include <linux/types.h>
#define TCPF_RST 0x04
`)
	// Extract complete top-level definitions so host builds need no libbpf.
	header := string(src)
	definition := func(start, end string) {
		_, rest, ok := strings.Cut(header, "\n"+start)
		body, _, complete := strings.Cut(rest, "\n"+end)
		if !ok || !complete {
			t.Fatalf("missing definition of %s", start)
		}
		code.WriteString(start + body + "\n" + end + "\n")
	}
	definition("enum tcp_srv_state {", "};")
	for _, name := range []string{"key", "flow", "stats", "seg"} {
		definition("struct tcp_srv_"+name+" {", "};")
	}
	code.WriteString(`
static int tcp_srv_flow_map, deletes, result;
static long bpf_map_delete_elem(int *map, const struct tcp_srv_key *key)
{
    assert(map == &tcp_srv_flow_map && key->port == 5201);
    deletes++;
    return result;
}

// Model another CPU's store to busy just before a zero-based atomic operation.
static struct script {
    unsigned op;
    struct {
        int enabled;
        __u64 value;
    } before[3];
} script;

static __always_inline void step(__u64 *p)
{
    unsigned op = script.op++;
    if (op < sizeof(script.before) / sizeof(script.before[0]) && script.before[op].enabled)
        *p = script.before[op].value;
}

static __always_inline __u64 hook_cas(__u64 *p, __u64 old, __u64 value)
{
    step(p);
    __atomic_compare_exchange_n(p, &old, value, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return old;
}

static __always_inline __u64 hook_xchg(__u64 *p, __u64 value)
{
    step(p);
    return __atomic_exchange_n(p, value, __ATOMIC_SEQ_CST);
}

#define __sync_val_compare_and_swap hook_cas
#define __sync_lock_test_and_set hook_xchg
`)
	definition("static __always_inline int tcp_srv_trylock(", "}")
	definition("static __always_inline __u64 tcp_srv_pending_rst(", "}")
	definition("static __always_inline void tcp_srv_release(", "}")
	definition("static __always_inline int tcp_srv_acquire(", "}")
	code.WriteString(`
static void check(int state, __u32 before, __u32 seq, __u32 committed, int err)
{
    struct tcp_srv_key key = {.port = 5201};
    struct tcp_srv_flow flow = {.state = state, .rcv_nxt = before};
    struct tcp_srv_stats owner = {}, peer = {};
    struct tcp_srv_seg rst = {.flags = TCPF_RST, .seq = seq};
    result = err;
    deletes = 0;
    assert(tcp_srv_trylock(&flow));
    assert(!tcp_srv_acquire(&flow, &rst, &peer, &key));
    assert(!tcp_srv_trylock(&flow) && deletes == 0);
    flow.rcv_nxt = committed;
    tcp_srv_release(&flow, &owner, &key);

    // RFC 5961 section 3.2 requires an exact match at the final receive point.
    assert(deletes == (seq == committed));
    assert(peer.rst_rcvd == 1 && peer.busy_drops == 0 && peer.reset_est == 0);
    int active = state == TS_ESTABLISHED || state == TS_LAST_ACK || state == TS_FIN_WAIT;
    assert(owner.reset_est == (active && seq == committed && err == 0));
    // A removed entry stays locked until LRU reuse.
    assert((flow.busy == 0) == (seq != committed || (err && err != -ENOENT)));
}

static __always_inline void check_fallback(__u32 seq, int new_owner)
{
    struct tcp_srv_key key = {.port = 5201};
    struct tcp_srv_flow flow = {.busy = 1, .state = TS_ESTABLISHED, .rcv_nxt = 101};
    struct tcp_srv_stats peer = {}, owner = {};
    struct tcp_srv_seg rst = {.flags = TCPF_RST, .seq = seq};
    result = deletes = 0;
    // The owner unlocks after trylock fails. Another CPU may lock before the exchange.
    script = (struct script){.before[1] = {1, 0}, .before[2] = {new_owner, 1}};
    assert(!tcp_srv_acquire(&flow, &rst, &peer, &key));
    assert(peer.rst_rcvd == 1 && peer.busy_drops == 0);
    if (new_owner) {
        assert(flow.busy == tcp_srv_pending_rst(seq) && deletes == 0 && peer.reset_est == 0);
        flow.rcv_nxt = 151;
        tcp_srv_release(&flow, &owner, &key);
        assert(deletes == 1 && owner.reset_est == 1 && flow.busy != 0);
    } else {
        assert(deletes == (seq == 101) && peer.reset_est == (seq == 101));
        assert((flow.busy != 0) == (seq == 101));
    }
}

static __always_inline void check_replacement(__u32 seq)
{
    struct tcp_srv_key key = {.port = 5201};
    struct tcp_srv_flow flow = {.busy = tcp_srv_pending_rst(101), .state = TS_ESTABLISHED, .rcv_nxt = 151};
    struct tcp_srv_stats owner = {};
    result = deletes = 0;
    // A second reset replaces the stale one just before the owner clears it.
    script = (struct script){.before[1] = {1, tcp_srv_pending_rst(seq)}};
    tcp_srv_release(&flow, &owner, &key);
    assert(deletes == (seq == 151) && owner.reset_est == (seq == 151));
    assert((flow.busy != 0) == (seq == 151));
}

int main(void)
{
    check(TS_ESTABLISHED, 101, 151, 151, 0); // RST follows 50 bytes still in flight
    check(TS_ESTABLISHED, 151, 101, 101, 0); // reply failed, receive point restored
    for (int state = TS_SYN_RCVD; state <= TS_TIME_WAIT; state++) {
        check(state, 101, 101, 101, 0);
        check(state, 101, 101, 151, 0);
        check(state, 151, 151, 101, 0);
        check(state, 101, 101, 101, -ENOENT);
        check(state, 101, 101, 101, -EINVAL);
    }
    check_fallback(101, 0);
    check_fallback(100, 0);
    check_fallback(151, 1);
    check_replacement(151);
    check_replacement(150);
}
`)
	bin := filepath.Join(t.TempDir(), "reset")
	build := exec.Command(cc, "-O2", "-Wall", "-Werror", "-x", "c", "-o", bin, "-")
	build.Stdin = strings.NewReader(code.String())
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile reset test: %v\n%s", err, out)
	}
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("reset handoff: %v\n%s", err, out)
	}
}

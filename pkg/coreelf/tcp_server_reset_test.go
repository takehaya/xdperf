package coreelf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// BPF_PROG_RUN cannot pause the owner between locking a flow and updating
// RCV.NXT. Run the same helpers on the host, stubbing only the map delete.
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

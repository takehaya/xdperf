# Stage 6 check data from the Cilium Datapath Plugin

This page holds the data from the check, run on 2026-10-21, of the shared VXLAN definitions against an external observer.
For the environment, the input hashes, the load results, the send conditions, the order in which keys are stored and the steps to reproduce, see [section 11.2 of the design notes](../../design_c_to_go_shared_defs.md#112-stage-6-check-with-the-cilium-datapath-plugin).
This is not performance comparison data.

| File | Contents |
|---|---|
| [s6dump.py](../../../ja/benchmarks/stage6-cilium/s6dump.py) | The map dump script used at the time. It takes the kind node name and the client's lxc device name as arguments |
| [runA.json](../../../ja/benchmarks/stage6-cilium/runA.json) | Dump taken after the Go version sent VNI 100 to 115 |
| [runBC.json](../../../ja/benchmarks/stage6-cilium/runBC.json) | Cumulative dump taken after the Go version sent VNI 200 and the C version sent VNI 300. It also contains the keys of run A |
| [objects.txt](../../../ja/benchmarks/stage6-cilium/objects.txt) | The SHA-256 recomputed from the four `.o` files of the time, the trap and `trace_printk` counts, and a BTF excerpt of `vx_inner_key` from `skb_bpfel.o` |

Each row of `entries` in the JSON is `[source IPv4, destination IPv4, source port, destination port, VNI, counter]`.
`target_prog` and `maps` are kernel IDs from that time; do not expect the same values when you run it again.
`raw_example` is the raw bytes of the first key read, and it does not necessarily correspond to the first row of the sorted `entries`.

`runA.json` has 16 keys of 1,000 each, 16,000 in total.
Read `runBC.json` in three parts: VNI 100 to 115, 200, and 300.
VNI 200 and 300 each have 256 keys of 93 or 94 each, 24,000 in total, and their distributions over source ports 65280 to 65535 match as well.
Every run matched source `192.168.0.1`, destination `192.168.0.2` and destination port 5060.
Runs B and C sent 24,000 packets for `--count 25600` because `--pps` at that time truncated by batch.
A batch was 2,000 packets, and 12 batches × 2,000 = 24,000 (fixed in [PR #133](https://github.com/takehaya/xdperf/pull/133)).
The JSON files hold the observer's counters; the sender's logs are not included.

The attachment of 182 hooks with no verifier errors (the Datapath Plugin DaemonSet was Running and did not restart after the load) was observed during the work.
It was also observed during the work that the XDP/tc of the host's upstream NIC, the cgroup root, the routes, the number of nft lines and external connectivity showed no difference between before the work, after the load and the end.
Those raw logs contain the host's IP addresses and are not included.

The saved data can be checked in the data directory (`docs/ja/benchmarks/stage6-cilium/`) as follows.
This performs no network operation and does not run XDPerf.

```sh
python3 - <<'PY'
import json
from pathlib import Path

run_a = json.loads(Path("runA.json").read_text())
run_bc = json.loads(Path("runBC.json").read_text())
a = run_a["entries"]
b = [e for e in run_bc["entries"] if e[4] == 200]
c = [e for e in run_bc["entries"] if e[4] == 300]
assert sorted(a) == sorted(e for e in run_bc["entries"] if 100 <= e[4] <= 115)
assert len(run_bc["entries"]) == len(a) + len(b) + len(c)
assert len(a) == 16 and {e[4] for e in a} == set(range(100, 116))
assert all(e[2] == 1024 and e[5] == 1000 for e in a)
for rows in (a, b, c):
    assert all(e[:2] == ["192.168.0.1", "192.168.0.2"] and e[3] == 5060 for e in rows)
    print("VNI", sorted({e[4] for e in rows}), "keys", len(rows), "packets", sum(e[5] for e in rows))
for rows in (b, c):
    assert len(rows) == 256 and {e[2] for e in rows} == set(range(65280, 65536))
    assert {e[5] for e in rows} == {93, 94}
    assert sum(e[5] for e in rows) == 24000
assert sorted((e[2], e[5]) for e in b) == sorted((e[2], e[5]) for e in c)
PY
```

To collect the data in a live environment, prepare Python 3, Docker, `nsenter`, `bpftool` and the target tracing link on the host, and run it in this form.

```sh
sudo python3 s6dump.py <kind-node-name> <client-lxc-device>
```

The script finds the `from_container` program in the node's network namespace and reads the `dpp_vx_flows` map that the `before` tracing link refers to.
It decodes keys as `<IIHHI`, following the BTF layout, and counters returned as bytes as little-endian integers.
This matches the byte order of the host that runs the BPF (little-endian on the x86_64 host that was checked).
It expects `bpftool -j` output in which keys and values come back as raw byte arrays, and it does not handle formatted keys.
It does not diagnose every kind of read failure or missing hook, so check that `target_prog`, `maps` and `entries` point at the expected objects.
The fields of the output JSON are `target_prog` (the target program ID), `maps` (the list of map IDs), `raw_example` (a raw key in hex) and `entries` (the decoded rows).
The output description at the top of the script leaves out `target_prog`, but the actual output includes it.
The script from that time is kept unchanged: if `bpftool` returns empty output, it reads it as `[]`, and `map show` can raise an `AttributeError` from `.get`.
If `target_prog` is `null`, `maps` or `entries` is empty, or the script ends with an exception, do not treat the read as successful; check the target hook, the permissions and the standard error of `bpftool`.
If getting the node's PID from Docker fails, the script searches the host's network namespace instead, so check the target node's PID before reading.
It does not handle maps with per-CPU values; it targets the `LRU_HASH` used here, which returns plain counter values.

The measurement variant lives outside the repository and is not included here.
The `host_*.txt` files, which contain the host's IP addresses, and the binaries are not included either.
The saved JSON files and the script are kept to record the observations of that time and how to interpret them.

# Paired comparison of tunnel parsing on receive

The baseline is `ad72a7f` and the changed version is `9277b88`.
The binaries and plugins were built with Go 1.25.5.
The raw logs, executables and SHA-256 records from that time were not kept.
The measurements ran on Linux 7.0.0-38-generic in a 32 vCPU KVM VM that exposes an AMD EPYC 7713P, over Linux veth; they do not show throughput on a physical NIC.

The sending, receiving, timing and end-of-run checks come from the existing mixbench.
The changes are that every condition is measured on both base and head, and that the runs use their own namespace names.
Four conditions, packet-only, a non-encapsulated TCP template, VXLAN and GENEVE, are measured with 1 and 4 workers over 6 blocks of 8 seconds each.
The base and head runs of each condition are adjacent, and the order of the conditions within a block and the order within each pair are randomized.
The mix is packet:TCP=3:1, and TCP uses 4 flows, MSS 1024 and window 32.
VXLAN and GENEVE use an outer IPv4/UDP LCO.
The BPF runtime counters for statistics are turned off, and the original setting is restored after the measurement.

Startup time runs from process start to the log line that marks the start of sending.
Mixed throughput is computed from the time between the start of sending and the start of the drain, and from the final counters.
Steady-state packet pps is computed from the first 6 intervals of the statistics log; the pps from the final counters, which the shutdown affects, is kept as well.
The paired difference is the mean of `head - base` over the blocks, and the paired change rate is the mean of `100 * (head / base - 1)`.
The two-sided 95% CI is computed from the sample standard deviation of the paired differences and the t distribution (5 degrees of freedom, coefficient 2.570581835636305).
No multiple-comparison correction is applied and no outliers are excluded.

The only measurement data kept in Git are `summary.csv`, `verify.py` for checking, and `report.py`, which generates the tables.
The results and their interpretation are in [the design notes](../../design_tcp_flow_template.md#stage-3-measurements).
What remains is [summary.csv](../../../ja/benchmarks/tcp-rx-tunnels/summary.csv), [verify.py](../../../ja/benchmarks/tcp-rx-tunnels/verify.py) and [report.py](../../../ja/benchmarks/tcp-rx-tunnels/report.py).
The raw logs, the per-trial raw.csv and derived.csv, the run order in schedule.json, the environment, the build information and the measurement scripts were not kept.
The original working directory has been deleted, and temporary areas outside the repository are not offered as a lasting place to keep data.

verify.py takes the input directory as its first argument and checks that all 96 trials are present, the error counts, the byte counts, and the paired differences and CIs.
The raw.csv, derived.csv and schedule.json it needs are gone, so the results cannot be recomputed from the current repository alone.
report.py can generate the tables from the committed aggregates.
That is not the same as recomputing from the raw data.

```sh
# From the repository root, print the tables from the remaining summary.csv
python3 docs/ja/benchmarks/tcp-rx-tunnels/report.py
```

## Functional checks

On the implementation commit `9277b88`, `make test` (`go test -v -exec sudo -race ./...`), `make test-runnable` and `make lint` passed.
The C WASM plugin was also built and the integration tests were run.
With the final state, which keeps the existing walk and includes the stack fix, all 13 example scenarios were run again and all passed.
The run logs from that time were not kept.

The new tcp-tunnels example runs gre, gre-key, gretap, ip6gre, ipip/SIT, ip6tnl, srv6, srv6-two, srv6-bare, mpls and gtpu for each of inner IPv4 and IPv6.
In all 22 cases, with real Linux devices as the peer, 4 flows completed, and the 77,830 bytes received and ACKed were checked.
In this environment no case was skipped or replaced by a BPF_PROG_RUN-only check.
GTP-U extension headers, up to 8 labels, SRH, nesting of different tunnel types, invalid lengths, truncation at every byte boundary and similar cases were checked further with BPF_PROG_RUN.

Once, in CI on Linux 6.1/6.6, the parser's total stack reached 544 bytes and the load failed.
`9277b88` fixed this by releasing the legacy walker's frame before calling the extended walker.
After the fix, [BPF load / data-plane CI](https://github.com/takehaya/xdperf/actions/runs/39294979917) passed on Linux 6.1, 6.6, 6.12, 6.18, 7.0, 7.1 and 7.2-rc2.
OCR ran 4 reviews with 4 reviewers; they led to fixes in the GTP-U receive rules, the handling of environment-dependent E2E tests, the boundary tests between the old and new walkers, and the completeness check of the aggregate tables, and no findings remain open.

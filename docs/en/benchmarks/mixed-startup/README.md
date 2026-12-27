# Mixed-mode startup time aggregates

These are the aggregates used for the paired comparisons in [the design and results](../../design_mixed_startup.md).
`initial/` compares `8844011`, and `second/` compares `ae262c4`, each with main `7b16bbc`.
`final/` compares `ec28839` with the same main; that version limits the base load to the original variables and reads each loop bound only once.
All three rounds of 96 trials each were aggregated, including the first round, which found a performance regression with no encapsulation and 1 worker.
The repository keeps each round's `summary.csv` and the check script `verify.py`.
The raw logs, per-trial values, executables and hash lists were not kept.
The original working directory has been deleted, and the results cannot be recomputed from the aggregates below alone.

- `initial/summary.csv`: the first round's means per condition and metric, and the 95% CIs of the paired differences and paired change rates.
- `second/summary.csv`: the same aggregates for the second round.
- `final/summary.csv`: the same aggregates for the final version.

Each condition is paired across 6 blocks, and the mean of the differences `head - base` is computed.
The 95% CI is `mean ± 2.570581835636305 * sample_stddev / sqrt(6)` (t distribution, 5 degrees of freedom).
The paired change rate `100 * (head / base - 1)` is also computed per block and aggregated with the same formula.
It is not the same as the ratio of the means.
No multiple-comparison correction is applied, and the absence of a significant difference is not taken as proof of equivalence.

[verify.py](../../../ja/benchmarks/mixed-startup/verify.py) is kept as the code that recomputes the paired differences and CIs from per-trial values.
Its inputs are each round's raw.csv, derived.csv, schedule.json, summary.csv, tcp-startup-raw.json and tcp-startup-summary.json, so it does not run on the committed summary.csv files alone.
It takes the input directories of the initial, second and final rounds as arguments and resolves relative paths against its own directory, which is the directory of the Japanese README (`docs/ja/benchmarks/mixed-startup/`).
Absolute paths also work, but the inputs from that time no longer exist, and there is no stored copy to point to for a recheck.

The procedure follows the existing mixbench, and every condition was measured on both versions.
6 blocks of 8 seconds each, 1 and 4 workers, packet-only, no encapsulation, VXLAN and GENEVE, no pps limit.
The mix is packet:TCP = 3:1, and TCP uses 4 flows, MSS 1024 and window 32, with a target of 1 TiB per flow.
VXLAN and GENEVE use an outer IPv4/UDP LCO, VNI 7, inner Ethernet/IPv4/TCP and no GENEVE options.
Steady-state pps for packet-only is computed over the 6 intervals between the first and the seventh statistics log lines.
Mixed pps and goodput are computed from the time between the start of sending and the start of the drain, and from the final counters.
The final ACKed byte count can include up to 128 KiB that was in flight when the drain started.
The ACKed bytes of all flows, the bytes the sink received, the connection count and the end states are checked.

The host ran Linux 7.0.0-38-generic and Go 1.25.5, and BPF was built with clang 22.1.8 in Docker.
The runs used a dedicated netns and a 4-queue veth, with the sending process pinned to CPUs 4–11, the workers to 4 or 4–7, and the sink to 12–15.
The random seeds were 121123 for the main measurement and 20261020 for plain TCP startup.

[initial/summary.csv](../../../ja/benchmarks/mixed-startup/initial/summary.csv), [second/summary.csv](../../../ja/benchmarks/mixed-startup/second/summary.csv) and [final/summary.csv](../../../ja/benchmarks/mixed-startup/final/summary.csv) are the aggregate data that remain.
The original measurement scripts, command list, run order, environment, BPF information, binaries, per-trial values of plain TCP startup and the instruction comparison records are gone.
Treat the measurement results in the text as the record from that time; this page does not claim that a third party can recheck the same inputs from this repository alone.

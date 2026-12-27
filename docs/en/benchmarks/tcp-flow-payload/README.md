# Performance comparison of TCP without the optional features

This page holds the aggregates behind the [stage 4 measurement record](../../design_tcp_flow_template.md#stage-4-measurements).
The baseline is `9117909` and the changed version is `9e9e9d2`; the comparison covers the existing paths, which use no Timestamps, no patterns and no per-flow parameters.
These results do not show the performance with those features enabled.

[summary.csv](../../../ja/benchmarks/tcp-flow-payload/summary.csv) aggregates 120 trials: packet, mixed31, template, VXLAN and GENEVE, each with 1 and 4 workers, over 6 blocks.
Each trial ran for 8 seconds with 4 TCP flows, MSS 1024, window 32, packet:TCP=3:1, batch 64 and pool 128.
These are veth measurements on a 32 vCPU KVM VM running Linux 7.0.0-38-generic, not results on a physical NIC.
The paired difference is head - base, and the paired change rate is the mean over the pairs of 100 * (head / base - 1).
The two-sided 95% CI uses the t distribution with 5 degrees of freedom and the coefficient 2.570581835636305; no outliers were excluded and no multiple-comparison correction was applied.

The raw logs, the raw and derived CSV files, schedule.json, the build information, the binaries and the measurement scripts were not kept.
The original working directory has been deleted.
[verify.py](../../../ja/benchmarks/tcp-flow-payload/verify.py) is kept as the code that recomputes the paired differences and CIs from per-trial values, but it does not run on summary.csv alone.
It takes the input directory as its first argument and needs raw.csv, derived.csv and schedule.json, plus flows.csv, sink.log and tx.log for each trial.
The inputs from that time no longer exist, so the aggregates cannot be rechecked from this repository alone.
Treat the text and the CSV as the aggregate record from that time.

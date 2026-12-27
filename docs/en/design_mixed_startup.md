# Faster mixed-mode startup

This document is the design of #124 and the measurement record from that time.
For current usage, see the [mixed transmission guide](mixed_variants.md); for the later RX parsing and the per-feature entry points, see the [TCP template design](design_tcp_flow_template.md).
The raw logs and binaries from that time were not kept, and the original working directory has been deleted.
The [aggregate CSVs and check code](benchmarks/mixed-startup/README.md) that remain are not enough to recompute the paired differences and confidence intervals.

## Plan before implementation

The baseline is `7b16bbc` on main (#120).
Mixed mode processes the plugin response after the normal BPF load, and then loads 4 more mixed-only programs.
In earlier measurements, this additional load took about 3.9 seconds, most of it spent verifying the mixed TCP TX and RX.

From the validated TCP templates, derive the number of outer header patches, whether UDP checksum LCO is used, and the upper bound of the checksum range.
Set the maximum over all groups into mixed-only read-only constants, so that the verifier can prune the unneeded iterations of the unrolled loops.
This applies only to the builder shared by mixed TCP TX and the RX replies.
The entry points, load order and constants of normal packet mode and `--tcp` do not change.
The mixed-only constants go in a separate rodata section, apart from the frozen constant map of the existing collection.
Load tests that omit the settings enable all features.

The idea of removing RX parsing for tunnels that are not used for sending is not adopted.
The [existing design](design_tcp_flow_template.md#receive-side-and-flow-matching) allows an asymmetric outer path, so the send templates alone cannot limit the tunnel formats or the depth that may be received.
RX parsing, including GENEVE options, keeps the range it accepted before.
The RX reply builder also uses the send templates, so that part can be shrunk safely.

Loading BPF and the plugin in parallel is not part of the first implementation.
First reduce the main cost of the additional load and measure; consider parallel loading only if it promises an effect on the startup time that remains.
Keeping the existing packet startup path and releasing resources when initialization fails take priority.

## Validation plan

- Unit tests of feature selection check no encapsulation, with and without LCO, multiple groups, and the nesting limit.
- BPF load tests and packet checks verify the checksums, lengths and flow state of the specialized TX and RX replies.
- Compare the BPF instructions of packet and normal TCP before and after regeneration, and also match the tag and size after load.
- Pass `go test -v -exec sudo -race ./...`, the E2E examples, lint and an OCR review.
- After opening the PR, request a Copilot review and fix valid findings. Wait for all checks to finish, including the CI checks on kernels 6.1 and later. Do not merge.

For the performance measurements, the mixbench script of that time was copied into the working directory.
That measurement script is not in the repository.
Build the baseline and the change with the same Go 1.25.5, and record the binary hashes and the commits.
Measure no encapsulation, VXLAN, GENEVE and packet-only with 1 and 4 workers, in 6 blocks, 8 seconds per run.
In every condition, base and head runs are adjacent, and their order is randomized.
Report the mean paired difference and a two-sided 95% confidence interval from the t distribution for startup seconds, packet pps and TCP goodput.
The steady-state interval for packets is computed with the existing procedure.
If there is a significant performance drop, find the cause and fix it; if a confidence interval is wide, record that limitation too.
Normal TCP startup is also compared in pairs, separately.
During the measurements, the raw data, run order, commands, environment information, logs and re-aggregation scripts were recorded, but they are no longer kept.

## Decisions during implementation

In the first implementation, which put a constant upper bound on the checksum range into the inner LCO loop, the packet test with several tunnels exceeded the verifier's limit of 1 million verified instructions.
With the range bound removed, and only the number of length patches, the number of outer IP headers, the number of UDP headers and whether LCO is used as constants, the same test passed.
This layout was adopted, and the unroll limits of the inner LCO loop and of the RX parser are kept.

Lint over all files had pre-existing failures.
`jq -e empty` returns exit code 4 even for valid JSON, so the syntax check is changed to `jq empty`.
Along with this, the existing YAML indentation and the trailing whitespace in 2 files that lint fixes automatically are cleaned up.

## Local validation

The following was checked with Go 1.25.5 on host kernel 7.0.0-38-generic.
BPF was regenerated with `make bpf-gen` using clang 22.1.8 in Docker.

- `make test` (`go test -v -exec sudo -race ./...`): all packages passed.
- `TestTCPZeroUDPEncapBPF` and the 2 existing encapsulation cases under sudo with race: passed.
- `examples/run_all.sh`: all 12 scenarios passed.
- `make lint`: passed on all files.
- OCR: independent reviews by 2 Principal and 2 Quality reviewers completed. An additional finding about the zero-only packet checks was addressed, and no findings remain open.

For the 8 programs (packet TX/RX, the 3 checksum stages, normal TCP TX/RX and TCP server RX), the relocated BPF instruction bytes matched main exactly.
The comparison script and the SHA-256 records were placed in a temporary work area at the time and are no longer kept.
The normal startup order and the RX tunnel parser are also unchanged.

For the design assumptions, see [mixed variants](design_mixed_variants.md), [TCP flow templates](design_tcp_flow_template.md) and [the XDP TCP engine](design_xdp_tcp.md).

Identity after load is checked with the BPF tag and `bytes_xlated`.
For some existing packet programs, `bytes_jited` differed by 3 to 6 bytes between trials even when the tag and the translated BPF length were the same.
An exact match of the JIT size was not used to decide that the BPF bytecode was unchanged.
The per-trial values are no longer available.

## Regression found in the first measurement, and its fix

The 96 trials of the first implementation `8844011` had 0 errors and 0 retransmissions, and the received bytes matched for all flows.
Startup time dropped by about 27% without encapsulation and by about 20% with VXLAN/GENEVE.
However, with no encapsulation and 1 worker, packet pps changed by −2.72% [95% CI: −4.62%, −0.81%] and TCP goodput by −2.76% [−4.69%, −0.83%], which did not meet the performance criterion for completion.
The aggregate of these 6 blocks is kept in [initial/summary.csv](../ja/benchmarks/mixed-startup/initial/summary.csv).
The per-trial raw data and binaries were not kept.

The fix skips the call to the encapsulation patch helper altogether when no outer length patch is needed.
Every corresponding outer IP/UDP header always has a length patch, so templates with no encapsulation or with MPLS only can be identified by this condition.
The inner IP/TCP patches are already done at this point.
The first implementation entered the helper even in this case, so the loads of the bound constants and the template checks remained.

After the fix, the same 96 trials were run again to completion, kept separate from the first round.
The unfavorable trials of the first round are neither excluded nor mixed with the results after the fix.

## Measurement conditions and instruction counts of the final version

The baseline is main `7b16bbc`, and the final version is `ec28839`.
The small aggregate CSVs and the check script are in the [measurement materials](benchmarks/mixed-startup/README.md).
The raw data and the list of executable hashes were not kept.
That README describes the remaining materials and the inputs that the check code needs.
All 3 rounds were paired comparisons in 6 blocks, run for 8 seconds each, with 1 and 4 workers, a mix ratio of 3:1, 4 TCP flows, MSS 1024 and window 32.
VXLAN/GENEVE used outer IPv4/UDP with LCO and inner Ethernet/IPv4/TCP.
Startup time is measured from process start to the send-start log line; mixed throughput is computed from the time between the send start and the drain start, and from the final counters.
For packet-only, the steady-state pps is computed from the first 6 intervals of the statistics log.
The paired difference and the paired change rate are computed per block, with a two-sided 95% CI from the t distribution (5 degrees of freedom).
No correction for multiple comparisons is applied.

The BPF instruction counts after load (`bytes_xlated / 8`) are as follows.
The RX parser stays shared; RX also gets smaller because the code that builds reply packets is specialized.

| Condition | main TX | Revised TX | main RX | Revised RX |
| --- | ---: | ---: | ---: | ---: |
| No encapsulation | 14,474 | 2,504 | 17,559 | 5,589 |
| VXLAN (LCO) | 14,474 | 6,271 | 17,559 | 9,356 |
| GENEVE (LCO) | 14,474 | 6,271 | 17,559 | 9,356 |

For the revised version, the affected mixed, TCP and BPF load tests and the added MPLS test were rerun under sudo with race, and the mixed / tcp-template / tcp-vxlan E2E tests were also rerun; all passed.
In an additional OCR round, 4 reviewers checked it too, and the requests to add checks of the MPLS prefix and the frame length were addressed.
The full test run and all 12 E2E tests of the first round are recorded separately from the scope that was rerun for the revised version.

## Excluding the mixed-only constants from the base load

A recheck found that, because of the embedded auto-generated `BpfVariables`, the mixed-only `.rodata.mixed` was also assigned during the base load.
Assigning a variable in `ebpf` also loads the map that the variable belongs to.
To keep the startup paths of packet and normal TCP unchanged, the base load is limited to the original 6 variables.
The return values and lifetimes of the existing variables are kept, and the mixed-only constants are used only when the mixed programs are loaded later.

This change itself touches only the Go initialization, and the BPF object does not change.
However, the second measurement below also found a performance drop, so the BPF side was fixed as well, and all 96 trials are measured again for the final version.

## VXLAN regression found in the second measurement

All 96 trials of `ae262c4` had 0 errors and 0 retransmissions, and the received bytes matched for all flows.
The significant drop with no encapsulation and 1 worker was gone, but with VXLAN and 1 worker, packet pps changed by −1.05% [95% CI: −1.77%, −0.32%] and TCP goodput by −1.09% [−1.88%, −0.31%], which still did not meet the criterion for completion.
The aggregate is kept in [second/summary.csv](../ja/benchmarks/mixed-startup/second/summary.csv).
The raw data and binaries were not kept.

Each unrolled iteration reloaded the `const volatile` bound, so needless loads remained even after the verifier pruned the branches.
This is changed to read the bound once right before each loop, and to read whether LCO is used once, outside the UDP loop.
The final version, which also includes the base load fix, was measured again.
The unfavorable results of the two earlier rounds are kept, and are not mixed into the aggregate of the final version.

## Local validation of the final version

On `ec28839`, `make test` (sudo with race on all packages), all 12 E2E examples and `make lint` were rerun and passed.
It was also confirmed that the base load leaves the mixed variables unassigned and still reads the original variables.
The relocated instructions of the 8 existing packet / normal TCP programs still matched main exactly in the final version.
The additional OCR round, with independent reviews by 4 reviewers, left no open findings.
The aggregate of the 96 trials of the final version is kept in [final/summary.csv](../ja/benchmarks/mixed-startup/final/summary.csv).
The per-trial values, including the 6 pairs of normal TCP startup, were not kept.

## Final measurement results

All 96 trials had 0 errors and 0 retransmissions, every flow finished, and the ACKed bytes matched the bytes received by the sink.
In the final version, mixed-mode startup time was significantly shorter in every condition: by about 27 to 28% without encapsulation and by about 19% with VXLAN/GENEVE.
No significant drop in packet pps or TCP goodput was detected with the 95% CIs of the paired differences in this round.
However, the change-rate CI with no encapsulation and 1 worker extends to about −5%, so this result does not prove equivalence or the absence of a small drop.
The measurements are limited to veth on this host, outer IPv4/LCO, and 1 and 4 workers, and do not guarantee the performance on other NICs, tunnel setups or kernels.
Compatibility with older kernels is checked separately by the load checks in CI.

In the tables, the paired difference is `head - main`, and the paired change rate is the mean over blocks of `100 * (head / main - 1)`.
The mean of the change rates differs from the ratio of the means.

### Startup time (seconds)

| Condition | worker | main | After | Paired difference [95% CI] | Paired change rate % [95% CI] |
| --- | --- | --- | --- | --- | --- |
| GENEVE | 1 | 6.464 | 5.231 | -1.233 [-1.320, -1.146] | -19.07 [-20.23, -17.91] |
| GENEVE | 4 | 6.429 | 5.218 | -1.211 [-1.260, -1.162] | -18.84 [-19.52, -18.15] |
| packet-only | 1 | 2.568 | 2.578 | 0.010 [-0.028, 0.049] | 0.42 [-1.08, 1.92] |
| packet-only | 4 | 2.552 | 2.551 | -0.001 [-0.042, 0.041] | -0.01 [-1.63, 1.61] |
| No encapsulation | 1 | 6.477 | 4.662 | -1.816 [-1.894, -1.738] | -28.03 [-29.08, -26.98] |
| No encapsulation | 4 | 6.409 | 4.666 | -1.744 [-1.802, -1.685] | -27.20 [-28.07, -26.34] |
| VXLAN | 1 | 6.456 | 5.258 | -1.198 [-1.240, -1.156] | -18.56 [-19.21, -17.90] |
| VXLAN | 4 | 6.418 | 5.218 | -1.200 [-1.271, -1.128] | -18.69 [-19.63, -17.75] |

### Packet TX in mixed mode (kpps)

| Condition | worker | main | After | Paired difference [95% CI] | Paired change rate % [95% CI] |
| --- | --- | --- | --- | --- | --- |
| GENEVE | 1 | 307.624 | 311.207 | 3.583 [1.874, 5.292] | 1.17 [0.61, 1.73] |
| GENEVE | 4 | 1628.638 | 1631.238 | 2.599 [-11.015, 16.213] | 0.16 [-0.67, 1.00] |
| No encapsulation | 1 | 251.056 | 247.428 | -3.629 [-12.706, 5.448] | -1.41 [-5.00, 2.18] |
| No encapsulation | 4 | 1388.521 | 1409.885 | 21.363 [8.850, 33.877] | 1.54 [0.63, 2.46] |
| VXLAN | 1 | 310.067 | 310.055 | -0.012 [-4.994, 4.971] | 0.00 [-1.61, 1.61] |
| VXLAN | 4 | 1630.361 | 1630.793 | 0.432 [-12.184, 13.049] | 0.03 [-0.74, 0.80] |

### TCP goodput (Mbit/s)

| Condition | worker | main | After | Paired difference [95% CI] | Paired change rate % [95% CI] |
| --- | --- | --- | --- | --- | --- |
| GENEVE | 1 | 839.632 | 849.244 | 9.612 [5.652, 13.572] | 1.15 [0.67, 1.62] |
| GENEVE | 4 | 4117.563 | 4115.152 | -2.411 [-32.512, 27.691] | -0.06 [-0.78, 0.67] |
| No encapsulation | 1 | 684.455 | 674.438 | -10.017 [-34.710, 14.676] | -1.43 [-5.00, 2.15] |
| No encapsulation | 4 | 3751.216 | 3809.257 | 58.042 [21.138, 94.945] | 1.55 [0.56, 2.54] |
| VXLAN | 1 | 846.392 | 845.678 | -0.714 [-14.139, 12.710] | -0.08 [-1.67, 1.51] |
| VXLAN | 4 | 4122.400 | 4123.753 | 1.353 [-27.809, 30.515] | 0.03 [-0.67, 0.74] |

### Packet-only steady-state TX (kpps)

| Condition | worker | main | After | Paired difference [95% CI] | Paired change rate % [95% CI] |
| --- | --- | --- | --- | --- | --- |
| packet-only | 1 | 750.289 | 750.152 | -0.137 [-5.712, 5.438] | -0.02 [-0.76, 0.73] |
| packet-only | 4 | 3025.459 | 3030.737 | 5.277 [-16.706, 27.261] | 0.18 [-0.55, 0.90] |

### Normal TCP startup

The 6 pairs of normal `--tcp` gave 2.354 seconds on main and 2.357 seconds for the final version, a paired difference of +0.003 seconds [95% CI: -0.011, +0.017 seconds].
No significant difference in startup time was detected for packet-only or for normal TCP.
Their load order and BPF instructions are unchanged.

### CI and materials for reproduction

The push CI of the implementation commit `ec28839` passed all 11 checks.
The BPF load checks passed on 6.1, 6.6, 6.12, 6.18, 7.0, 7.1 and 7.2-rc2 (source build).
The checks after opening the PR and the Copilot review are also followed separately until they finish.

The aggregate CSVs of all 3 rounds and the existing check script are stored in [benchmarks/mixed-startup](benchmarks/mixed-startup/README.md).
The raw logs, raw/derived CSVs, run order, build information, normal TCP startup measurements and instruction comparison results were not kept.
The original working directory has been deleted, and the inputs that verify.py needs cannot be restored from the repository alone.
